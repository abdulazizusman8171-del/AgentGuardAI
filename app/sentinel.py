"""Sentinel (roadmap Phase 4): continuous wallet monitoring and alerts.

Sentinel keeps a snapshot (native balance + standing permissions, via the chain
adapters) of every watched wallet. Each run takes a new snapshot, compares it with
the last one using the watch's rules, stores alerts, and notifies the owner by
email and/or a signed webhook. Run the worker with:

    python -m app.sentinel_worker --interval 300

It is read-only: Sentinel never signs or sends blockchain transactions.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import time
from urllib.parse import urlparse

import httpx

DEFAULT_RULES = {
    "balance_drop_percent": 20,       # alert when the native balance falls by at least this %
    "new_unlimited_permission": True,  # a new unlimited allowance / operator / full-access key
    "new_critical_permission": True,   # any new permission AccessShield rates critical
    "any_new_permission": False,       # every new permission, whatever its risk
    "permission_revoked": False,       # a permission disappeared (useful to confirm revocations)
}
MAX_WATCHES_PER_USER = 25
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def validate_rules(rules) -> dict:
    if rules is None:
        return dict(DEFAULT_RULES)
    if not isinstance(rules, dict):
        raise ValueError("rules must be an object")
    unknown = set(rules) - set(DEFAULT_RULES)
    if unknown:
        raise ValueError(f"Unknown rule(s): {', '.join(sorted(unknown))}")
    merged = dict(DEFAULT_RULES)
    for name, value in rules.items():
        if name == "balance_drop_percent":
            if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))
                                      or not 0 < value <= 100):
                raise ValueError("balance_drop_percent must be between 0 and 100, or null")
        elif type(value) is not bool:
            raise ValueError(f"{name} must be true or false")
        merged[name] = value
    return merged


def validate_webhook_url(url):
    """Allow only public https endpoints (basic SSRF protection)."""
    if url in (None, ""):
        return None
    if not isinstance(url, str) or len(url) > 500:
        raise ValueError("Invalid webhook URL")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Webhook URL must use https://")
    host = parsed.hostname.lower()
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".internal") or host.endswith(".local"):
        raise ValueError("Webhook URL must be a public host")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                           or ip.is_multicast or ip.is_unspecified):
        raise ValueError("Webhook URL must be a public host")
    return url


def new_webhook_secret() -> str:
    return "whsec_" + secrets.token_urlsafe(32)


def sign_payload(secret: str, body: bytes, timestamp: int) -> str:
    message = f"{timestamp}.".encode() + body
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def evaluate_rules(previous: dict | None, current: dict, rules: dict) -> list[dict]:
    """Compare two snapshots of one wallet and return the alerts the rules call for."""
    if previous is None:
        return []
    alerts = []
    before = {p["key"]: p for p in previous.get("permissions", [])}
    after = {p["key"]: p for p in current.get("permissions", [])}

    for key in sorted(after.keys() - before.keys()):
        perm = after[key]
        severity = None
        if rules.get("new_critical_permission") and perm.get("risk") == "critical":
            severity = "critical"
        if rules.get("new_unlimited_permission") and perm.get("unlimited"):
            severity = severity or "high"
        if rules.get("any_new_permission"):
            severity = severity or ("medium" if perm.get("risk") in ("medium", "low") else perm.get("risk"))
        if severity:
            alerts.append({
                "rule": "new_permission",
                "severity": severity,
                "title": f"New {perm.get('kind', 'permission').replace('_', ' ')} granted to {perm.get('grantee')}",
                "details": {"permission": perm},
            })

    if rules.get("permission_revoked"):
        for key in sorted(before.keys() - after.keys()):
            perm = before[key]
            alerts.append({
                "rule": "permission_revoked",
                "severity": "low",
                "title": f"Permission for {perm.get('grantee')} was revoked",
                "details": {"permission": perm},
            })

    threshold = rules.get("balance_drop_percent")
    try:
        old_balance, new_balance = int(previous.get("balance", 0)), int(current.get("balance", 0))
    except (TypeError, ValueError):
        old_balance = new_balance = 0
    if threshold and old_balance > 0 and new_balance < old_balance:
        drop = (old_balance - new_balance) * 100 / old_balance
        if drop >= threshold:
            alerts.append({
                "rule": "balance_drop",
                "severity": "critical" if drop >= 50 else "high",
                "title": f"Balance fell {drop:.1f}% since the last check",
                "details": {"before": str(old_balance), "after": str(new_balance), "drop_percent": round(drop, 2)},
            })
    alerts.sort(key=lambda a: SEVERITY_ORDER.get(a["severity"], 9))
    return alerts


class Notifier:
    """Delivers alerts by email and signed webhook; both are injectable for tests."""

    def __init__(self, send_email=None, post=None):
        if send_email is None:
            from app.email_service import send_sentinel_alert_email
            send_email = send_sentinel_alert_email
        self.send_email = send_email
        self.post = post or (lambda url, content, headers: httpx.post(url, content=content, headers=headers,
                                                                       timeout=10).status_code)

    def deliver(self, watch: dict, alert: dict, email: str | None) -> dict:
        result = {}
        if watch.get("email_alerts") and email:
            try:
                body = (f"AgentGuard Sentinel alert for {watch['account']} on {watch['network']}\n\n"
                        f"{alert['severity'].upper()}: {alert['title']}\n\n"
                        f"Details: {json.dumps(alert['details'], indent=2)[:3000]}\n\n"
                        "Review it in your AgentGuard dashboard. AgentGuard never moves funds for you.")
                self.send_email(email, f"[AgentGuard] {alert['severity'].upper()}: {alert['title']}", body)
                result["email"] = "sent"
            except Exception as error:  # delivery failure must not stop monitoring
                result["email"] = f"failed: {type(error).__name__}"
        if watch.get("webhook_url") and watch.get("webhook_secret"):
            timestamp = int(time.time())
            body = json.dumps({"type": "agentguard.sentinel.alert", "network": watch["network"],
                               "account": watch["account"], "alert": alert, "timestamp": timestamp},
                              sort_keys=True).encode()
            headers = {"Content-Type": "application/json",
                       "X-AgentGuard-Timestamp": str(timestamp),
                       "X-AgentGuard-Signature": "sha256=" + sign_payload(watch["webhook_secret"], body, timestamp)}
            try:
                status = self.post(watch["webhook_url"], body, headers)
                result["webhook"] = "sent" if 200 <= int(status) < 300 else f"failed: HTTP {status}"
            except Exception as error:
                result["webhook"] = f"failed: {type(error).__name__}"
        return result


def run_once(tracker, adapter_factory, notifier: Notifier, now: int | None = None) -> dict:
    """Check every active watch once. Errors on one wallet never stop the others."""
    now = now or int(time.time())
    checked = created = errors = 0
    for watch in tracker.list_active_sentinel_watches():
        checked += 1
        try:
            adapter = adapter_factory(watch["network"])
            snapshot = adapter.snapshot(watch["account"])
        except Exception as error:
            errors += 1
            tracker.record_sentinel_check(watch["id"], None, now, f"{type(error).__name__}: {error}"[:500])
            continue
        alerts = evaluate_rules(watch.get("last_snapshot"), snapshot, watch["rules"])
        user = tracker.get_user_by_id(watch["user_id"])
        email = user.get("email") if isinstance(user, dict) else None
        for alert in alerts:
            alert_id = tracker.create_sentinel_alert(watch["id"], watch["user_id"], alert, now)
            delivered = notifier.deliver(watch, alert, email)
            tracker.mark_sentinel_alert_delivered(alert_id, delivered)
            created += 1
        tracker.record_sentinel_check(watch["id"], snapshot, now, None)
    tracker.record_sentinel_heartbeat(now, checked, created, errors)
    return {"watches_checked": checked, "alerts_created": created, "errors": errors, "ran_at": now}
