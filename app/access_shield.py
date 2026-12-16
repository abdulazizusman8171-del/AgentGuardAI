"""AccessShield (roadmap Phase 3): standing-permission scanning, history and revocation guidance.

AccessShield answers "who can move my funds right now?" for a wallet on NEAR,
Ethereum, BNB Smart Chain or Solana. It never signs or sends anything: every
revocation is returned as guidance (and, on EVM chains, ready-made calldata)
for the owner to sign in their own wallet.
"""

from __future__ import annotations

RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
RISK_WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 1}


def summarize(permissions: list[dict]) -> dict:
    counts = {level: 0 for level in RISK_ORDER}
    for perm in permissions:
        counts[perm.get("risk", "medium")] = counts.get(perm.get("risk", "medium"), 0) + 1
    exposure = min(100, sum(RISK_WEIGHT.get(p.get("risk"), 8) for p in permissions))
    unlimited = sum(1 for p in permissions if p.get("unlimited"))
    if counts["critical"]:
        headline = f"{counts['critical']} critical permission(s) should be revoked now"
    elif counts["high"]:
        headline = f"{counts['high']} high-risk permission(s) to review"
    elif permissions:
        headline = "No critical permissions found"
    else:
        headline = "No standing permissions found"
    return {
        "total": len(permissions),
        "by_risk": counts,
        "unlimited": unlimited,
        "exposure_score": exposure,
        "headline": headline,
    }


def diff(previous: list[dict] | None, current: list[dict]) -> dict:
    """What changed since the previous scan of the same wallet."""
    if previous is None:
        return {"first_scan": True, "added": [], "removed": [], "changed": []}
    before = {p["key"]: p for p in previous}
    after = {p["key"]: p for p in current}
    changed = []
    for key in sorted(before.keys() & after.keys()):
        old, new = before[key], after[key]
        fields = [f for f in ("amount", "unlimited", "risk") if old.get(f) != new.get(f)]
        if fields:
            changed.append({"key": key, "fields": fields,
                            "before": {f: old.get(f) for f in fields},
                            "after": {f: new.get(f) for f in fields}})
    return {
        "first_scan": False,
        "added": [after[k] for k in sorted(after.keys() - before.keys())],
        "removed": [before[k] for k in sorted(before.keys() - after.keys())],
        "changed": changed,
    }


def scan(adapter, account: str) -> dict:
    """Collect and rank all standing permissions for ``account`` on the adapter's chain."""
    account = adapter.validate_address(account)
    permissions = [p.to_dict() for p in adapter.get_permissions(account)]
    permissions.sort(key=lambda p: (RISK_ORDER.get(p["risk"], 9), p["kind"], p["grantee"]))
    return {
        "network": adapter.network,
        "account": account,
        "permissions": permissions,
        "summary": summarize(permissions),
        "revocation_plan": [
            {"key": p["key"], "risk": p["risk"], **p["revoke"]}
            for p in permissions if p["risk"] in ("critical", "high")
        ],
    }
