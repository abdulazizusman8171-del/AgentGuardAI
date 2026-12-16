"""Phase 4: Sentinel rules, worker, notifications, API and isolation."""

import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import api, sentinel
from app.auth import hash_password
from app.chains import ChainError
from app.chains.base import ChainAdapter, Permission
from app.storage import SQLiteTransactionTracker

PASSWORD = "SentinelPassword123!"
WALLET = "0x" + "a1" * 20
DRAINER = "0x" + "dd" * 20
TOKEN = "0x" + "70" * 20


def perm(grantee=DRAINER, risk="critical", unlimited=True, kind="token_allowance"):
    return Permission("ethereum", WALLET, kind, grantee, TOKEN, "1", unlimited, risk).to_dict()


class FakeChain(ChainAdapter):
    network = "ethereum"

    def __init__(self):
        self.balance = 10 ** 18
        self.permissions = []
        self.fail = False

    def get_native_balance(self, account):
        if self.fail:
            raise ChainError("RPC down")
        return str(self.balance)

    def get_permissions(self, account):
        return [Permission(**{k: v for k, v in p.items() if k != "key"}) for p in self.permissions]


class TestRules(unittest.TestCase):

    def snap(self, balance, permissions):
        return {"balance": str(balance), "permissions": permissions}

    def test_first_snapshot_never_alerts(self):
        self.assertEqual(sentinel.evaluate_rules(None, self.snap(1, [perm()]), sentinel.DEFAULT_RULES), [])

    def test_new_critical_unlimited_permission(self):
        alerts = sentinel.evaluate_rules(self.snap(100, []), self.snap(100, [perm()]), sentinel.DEFAULT_RULES)
        self.assertEqual([(a["rule"], a["severity"]) for a in alerts], [("new_permission", "critical")])

    def test_low_risk_permission_ignored_by_default_but_caught_with_any(self):
        low = perm(risk="low", unlimited=False)
        self.assertEqual(sentinel.evaluate_rules(self.snap(1, []), self.snap(1, [low]), sentinel.DEFAULT_RULES), [])
        rules = {**sentinel.DEFAULT_RULES, "any_new_permission": True}
        self.assertEqual(len(sentinel.evaluate_rules(self.snap(1, []), self.snap(1, [low]), rules)), 1)

    def test_balance_drop(self):
        alerts = sentinel.evaluate_rules(self.snap(1000, []), self.snap(400, []), sentinel.DEFAULT_RULES)
        self.assertEqual(alerts[0]["rule"], "balance_drop")
        self.assertEqual(alerts[0]["severity"], "critical")
        self.assertEqual(sentinel.evaluate_rules(self.snap(1000, []), self.snap(900, []), sentinel.DEFAULT_RULES), [])
        self.assertEqual(sentinel.evaluate_rules(self.snap(1000, []), self.snap(2000, []), sentinel.DEFAULT_RULES), [])

    def test_revocation_rule(self):
        rules = {**sentinel.DEFAULT_RULES, "permission_revoked": True}
        alerts = sentinel.evaluate_rules(self.snap(1, [perm()]), self.snap(1, []), rules)
        self.assertEqual(alerts[0]["rule"], "permission_revoked")

    def test_rule_validation(self):
        self.assertEqual(sentinel.validate_rules(None), sentinel.DEFAULT_RULES)
        for bad in ({"nope": True}, {"balance_drop_percent": 0}, {"balance_drop_percent": 150},
                    {"new_critical_permission": "yes"}, []):
            with self.assertRaises(ValueError, msg=bad):
                sentinel.validate_rules(bad)

    def test_webhook_url_validation(self):
        self.assertEqual(sentinel.validate_webhook_url("https://hooks.example.com/x"), "https://hooks.example.com/x")
        for bad in ("http://hooks.example.com", "https://localhost/x", "https://127.0.0.1/x", "https://10.0.0.5/x",
                    "https://169.254.169.254/latest", "https://db.internal/x", "ftp://x"):
            with self.assertRaises(ValueError, msg=bad):
                sentinel.validate_webhook_url(bad)

    def test_signature(self):
        sig = sentinel.sign_payload("whsec_x", b'{"a":1}', 1700000000)
        import hashlib
        import hmac
        self.assertEqual(sig, hmac.new(b"whsec_x", b'1700000000.{"a":1}', hashlib.sha256).hexdigest())


class TestWorkerAndApi(unittest.TestCase):

    def setUp(self):
        os.environ["AGENTGUARD_COOKIE_SECURE"] = "false"
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tracker = SQLiteTransactionTracker(Path(self.temp_dir.name) / "sentinel.db")
        api.tracker = self.tracker
        self.chain = FakeChain()
        self.previous_factory = api.chain_adapter_factory
        api.chain_adapter_factory = self.factory
        self.emails, self.webhooks = [], []
        self.notifier = sentinel.Notifier(
            send_email=lambda to, subject, body: self.emails.append((to, subject)),
            post=lambda url, content, headers: self.webhooks.append((url, content, headers)) or 200,
        )
        self.clients = []
        self.alice = self._login("alice-sentinel@example.com")
        self.mallory = self._login("mallory-sentinel@example.com")

    def tearDown(self):
        api.chain_adapter_factory = self.previous_factory
        for client in self.clients:
            client.close()
        self.temp_dir.cleanup()

    def factory(self, network):
        if network != "ethereum":
            raise ValueError("Unsupported blockchain network")
        return self.chain

    def _login(self, email):
        now = int(time.time())
        user_id = self.tracker.create_user(email, *hash_password(PASSWORD), now)
        self.tracker.verify_user_email(user_id, now)
        client = TestClient(api.app)
        self.clients.append(client)
        self.assertEqual(client.post("/auth/login", json={"email": email, "password": PASSWORD}).status_code, 200)
        return client

    def _csrf(self, client):
        return {"X-CSRF-Token": client.cookies.get("agentguard_csrf")}

    def _watch(self, client, **extra):
        return client.post("/sentinel/watches", json={"network": "ethereum", "account": WALLET, "label": "Treasury",
                                                      **extra}, headers=self._csrf(client))

    def _run(self):
        return sentinel.run_once(self.tracker, self.factory, self.notifier)

    def test_end_to_end_alert_with_email_and_signed_webhook(self):
        created = self._watch(self.alice, webhook_url="https://hooks.example.com/agentguard")
        self.assertEqual(created.status_code, 200, created.text)
        secret = created.json()["webhook_secret"]
        self.assertEqual(self._run()["alerts_created"], 0)  # baseline snapshot
        self.chain.permissions = [perm()]
        self.chain.balance = 10 ** 17
        result = self._run()
        self.assertEqual(result["alerts_created"], 2)
        alerts = self.alice.get("/sentinel/alerts").json()["alerts"]
        self.assertEqual({a["rule"] for a in alerts}, {"new_permission", "balance_drop"})
        self.assertTrue(all(a["delivered"] == {"email": "sent", "webhook": "sent"} for a in alerts))
        self.assertEqual(self.emails[0][0], "alice-sentinel@example.com")
        url, body, headers = self.webhooks[0]
        expected = sentinel.sign_payload(secret, body, int(headers["X-AgentGuard-Timestamp"]))
        self.assertEqual(headers["X-AgentGuard-Signature"], "sha256=" + expected)
        self.assertEqual(json.loads(body)["account"], WALLET)
        self.assertEqual(self._run()["alerts_created"], 0)  # no change, no new alert

    def test_acknowledge_and_unacknowledged_filter(self):
        self._watch(self.alice)
        self._run()
        self.chain.permissions = [perm()]
        self._run()
        alert_id = self.alice.get("/sentinel/alerts").json()["alerts"][0]["id"]
        self.assertEqual(self.alice.post(f"/sentinel/alerts/{alert_id}/acknowledge",
                                         headers=self._csrf(self.alice)).status_code, 200)
        self.assertEqual(self.alice.get("/sentinel/alerts?unacknowledged=true").json()["alerts"], [])

    def test_chain_failure_is_recorded_and_does_not_stop_worker(self):
        self._watch(self.alice)
        self.chain.fail = True
        result = self._run()
        self.assertEqual(result["errors"], 1)
        watch = self.alice.get("/sentinel/watches").json()["watches"][0]
        self.assertIn("RPC down", watch["last_error"])
        status = self.alice.get("/sentinel/status").json()
        self.assertEqual(status["worker"]["errors"], 1)

    def test_delivery_failure_does_not_lose_alert(self):
        self.notifier.send_email = lambda *a: (_ for _ in ()).throw(RuntimeError("smtp down"))
        self._watch(self.alice)
        self._run()
        self.chain.permissions = [perm()]
        self._run()
        alert = self.alice.get("/sentinel/alerts").json()["alerts"][0]
        self.assertEqual(alert["delivered"], {"email": "failed: RuntimeError"})

    def test_isolation(self):
        watch_id = self._watch(self.alice).json()["id"]
        self._run()
        self.chain.permissions = [perm()]
        self._run()
        alert_id = self.alice.get("/sentinel/alerts").json()["alerts"][0]["id"]
        self.assertEqual(self.mallory.get("/sentinel/watches").json()["watches"], [])
        self.assertEqual(self.mallory.get("/sentinel/alerts").json()["alerts"], [])
        self.assertEqual(self.mallory.delete(f"/sentinel/watches/{watch_id}", headers=self._csrf(self.mallory)).status_code, 404)
        self.assertEqual(self.mallory.post(f"/sentinel/alerts/{alert_id}/acknowledge",
                                           headers=self._csrf(self.mallory)).status_code, 404)
        self.assertNotIn("webhook_secret", json.dumps(self.alice.get("/sentinel/watches").json()))

    def test_validation_limits_and_protection(self):
        self.assertEqual(self._watch(self.alice, rules={"bogus": True}).status_code, 400)
        self.assertEqual(self._watch(self.alice, webhook_url="https://127.0.0.1/hook").status_code, 400)
        self.assertEqual(self._watch(self.alice).status_code, 200)
        self.assertEqual(self._watch(self.alice).status_code, 400)  # duplicate
        no_csrf = self.alice.post("/sentinel/watches", json={"network": "ethereum", "account": WALLET})
        self.assertEqual(no_csrf.status_code, 403)
        anonymous = TestClient(api.app)
        self.clients.append(anonymous)
        self.assertEqual(anonymous.get("/sentinel/alerts").status_code, 401)

    def test_watch_limit(self):
        previous = sentinel.MAX_WATCHES_PER_USER
        sentinel.MAX_WATCHES_PER_USER = 1
        try:
            self.assertEqual(self._watch(self.alice).status_code, 200)
            other = self.alice.post("/sentinel/watches", json={"network": "ethereum", "account": "0x" + "b2" * 20},
                                    headers=self._csrf(self.alice))
            self.assertEqual(other.status_code, 400)
            self.assertIn("limit", other.text)
        finally:
            sentinel.MAX_WATCHES_PER_USER = previous

    def test_delete_watch_stops_monitoring(self):
        watch_id = self._watch(self.alice).json()["id"]
        self.assertEqual(self.alice.delete(f"/sentinel/watches/{watch_id}", headers=self._csrf(self.alice)).status_code, 200)
        self.assertEqual(self._run()["watches_checked"], 0)


if __name__ == "__main__":
    unittest.main()
