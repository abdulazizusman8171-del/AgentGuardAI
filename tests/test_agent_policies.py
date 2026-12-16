"""Phase 7: per-agent policies bound to developer API keys, enforced server-side."""

import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient

from app import api
from app.agent_gateway import apply_agent_policy
from app.auth import hash_password
from app.storage import SQLiteTransactionTracker

PASSWORD = "AgentPolicyPassword123!"


class TestAgentPolicies(unittest.TestCase):

    def setUp(self):
        os.environ["AGENTGUARD_COOKIE_SECURE"] = "false"
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tracker = SQLiteTransactionTracker(Path(self.temp_dir.name) / "agents.db")
        api.tracker = self.tracker
        api.BLOCKED_RECIPIENTS = []
        api._gateway_rate_limit_buckets = {} if hasattr(api, "_gateway_rate_limit_buckets") else None
        self.clients = []
        self.owner, self.owner_id = self._login("owner-agents@example.com")
        self.other, self.other_id = self._login("other-agents@example.com")
        self.tracker.add_trusted_recipient(self.owner_id, "near", "bob.near", "Bob", int(time.time()))
        self.key_id, self.key = self._create_key(self.owner)
        self.agent = TestClient(api.app)
        self.clients.append(self.agent)
        self._n = 0

    def tearDown(self):
        for client in self.clients:
            client.close()
        self.temp_dir.cleanup()

    def _login(self, email):
        now = int(time.time())
        password_hash, password_salt = hash_password(PASSWORD)
        user_id = self.tracker.create_user(email, password_hash, password_salt, now)
        self.tracker.verify_user_email(user_id, now)
        client = TestClient(api.app)
        self.clients.append(client)
        self.assertEqual(client.post("/auth/login", json={"email": email, "password": PASSWORD}).status_code, 200)
        return client, user_id

    @staticmethod
    def _csrf(client):
        return {"X-CSRF-Token": client.cookies.get("agentguard_csrf")}

    def _create_key(self, client):
        response = client.post("/developer/api-keys", json={"name": "trading-agent"}, headers=self._csrf(client))
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["id"], response.json()["api_key"]

    def _policy(self, client=None, key_id=None, **policy):
        client = client or self.owner
        return client.put(
            f"/developer/api-keys/{key_id or self.key_id}/policy", json=policy, headers=self._csrf(client)
        )

    def _inspect(self, amount=0.5, network="near", recipient="bob.near"):
        self._n += 1
        response = self.agent.post(
            "/agent/inspect",
            json={
                "transaction_id": f"agent-{self._n}-{time.time_ns()}",
                "network": network,
                "amount": amount,
                "recipient_address": recipient,
            },
            headers={"X-API-Key": self.key},
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    # --- behaviour without a policy is unchanged --------------------------------

    def test_no_policy_keeps_default_behaviour(self):
        result = self._inspect()
        self.assertEqual(result["gateway_status"], "PERMITTED")
        self.assertNotIn("agent_policy", result)

    # --- each control -----------------------------------------------------------

    def test_per_transaction_limit(self):
        self.assertEqual(self._policy(max_transaction_amount=0.25).status_code, 200)
        self.assertEqual(self._inspect(amount=0.2)["gateway_status"], "PERMITTED")
        result = self._inspect(amount=0.3)
        self.assertEqual(result["gateway_status"], "REJECTED")
        self.assertIn("Agent policy per-transaction limit exceeded", result["security_report"]["reasons"])

    def test_daily_limit(self):
        self._policy(daily_limit=1.0)
        self.assertEqual(self._inspect(amount=0.6)["gateway_status"], "PERMITTED")
        result = self._inspect(amount=0.6)
        self.assertEqual(result["gateway_status"], "REJECTED")
        self.assertIn("Agent policy daily limit reached", result["security_report"]["reasons"])
        self.assertEqual(self._inspect(amount=0.4)["gateway_status"], "PERMITTED")
        status = self.owner.get(f"/developer/api-keys/{self.key_id}/policy").json()
        self.assertAlmostEqual(status["permitted_volume_today"], 1.0)

    def test_daily_limit_holds_under_parallel_requests(self):
        self._policy(daily_limit=1.0)

        def inspect(i):
            return self.agent.post(
                "/agent/inspect",
                json={"transaction_id": f"race-{i}", "network": "near", "amount": 0.3,
                      "recipient_address": "bob.near"},
                headers={"X-API-Key": self.key},
            ).json().get("gateway_status")

        with ThreadPoolExecutor(max_workers=8) as pool:
            statuses = list(pool.map(inspect, range(8)))
        self.assertEqual(statuses.count("PERMITTED"), 3, statuses)
        self.assertEqual(statuses.count("REJECTED"), 5, statuses)  # no errors, no lost requests

    def test_allowed_networks(self):
        self._policy(allowed_networks=["ethereum"])
        result = self._inspect(network="near")
        self.assertEqual(result["gateway_status"], "REJECTED")
        self.assertIn("Agent policy does not allow the near network", result["security_report"]["reasons"])

    def test_always_require_approval(self):
        self._policy(always_require_approval=True)
        result = self._inspect(amount=0.1)
        self.assertEqual(result["gateway_status"], "APPROVAL_REQUIRED")
        self.assertTrue(result["human_approval_required"])

    def test_policy_never_loosens_engine_decision(self):
        self._policy(max_transaction_amount=100, daily_limit=1000)
        result = self._inspect(amount=50)  # engine BLOCKs over its spending limit
        self.assertEqual(result["gateway_status"], "REJECTED")
        result = self._inspect(recipient="drainer-contract.near")  # untrusted -> approval
        self.assertEqual(result["gateway_status"], "APPROVAL_REQUIRED")

    def test_approval_required_does_not_consume_daily_volume(self):
        self._policy(daily_limit=1.0)
        self._inspect(amount=0.9, recipient="drainer-contract.near")
        self.assertEqual(self._inspect(amount=0.9)["gateway_status"], "PERMITTED")

    # --- validation, ownership, protection ---------------------------------------

    def test_invalid_policies_rejected(self):
        for bad in (
            {"max_transaction_amount": -1},
            {"max_transaction_amount": "5"},
            {"daily_limit": 0},
            {"max_transaction_amount": 5, "daily_limit": 1},
            {"allowed_networks": []},
            {"allowed_networks": ["dogecoin"]},
            {"always_require_approval": "yes"},
        ):
            self.assertEqual(self._policy(**bad).status_code, 400, bad)

    def test_other_user_cannot_read_or_change_policy(self):
        self._policy(max_transaction_amount=0.25)
        self.assertEqual(self.other.get(f"/developer/api-keys/{self.key_id}/policy").status_code, 404)
        self.assertEqual(self._policy(client=self.other, max_transaction_amount=999).status_code, 404)
        self.assertEqual(self._inspect(amount=0.3)["gateway_status"], "REJECTED")

    def test_policy_change_requires_csrf_and_login(self):
        no_csrf = self.owner.put(f"/developer/api-keys/{self.key_id}/policy", json={"daily_limit": 5})
        self.assertEqual(no_csrf.status_code, 403)
        self.assertEqual(self.agent.get(f"/developer/api-keys/{self.key_id}/policy").status_code, 401)

    def test_agent_cannot_change_its_own_policy_with_api_key(self):
        response = self.agent.put(
            f"/developer/api-keys/{self.key_id}/policy",
            json={"max_transaction_amount": 999},
            headers={"X-API-Key": self.key},
        )
        self.assertIn(response.status_code, (401, 403))

    def test_revoked_key_policy_cannot_be_set(self):
        self.owner.delete(f"/developer/api-keys/{self.key_id}", headers=self._csrf(self.owner))
        self.assertEqual(self._policy(daily_limit=5).status_code, 404)


class TestAgentVolumeReservationConcurrency(unittest.TestCase):
    """The daily limit must hold when many workers reserve at once (direct storage test)."""

    def test_parallel_reservations_never_exceed_daily_limit(self):
        import threading
        with tempfile.TemporaryDirectory() as temp_dir:
            tracker = SQLiteTransactionTracker(Path(temp_dir) / "race.db")
            now = int(time.time())
            user_id = tracker.create_user("race@example.com", *hash_password(PASSWORD), now)
            tracker.verify_user_email(user_id, now)
            key_id = tracker.create_developer_api_key(user_id, "k", "a" * 64, "ag_live_x", now)
            barrier = threading.Barrier(16)
            results, errors = [], []

            def worker():
                barrier.wait()
                try:
                    results.append(tracker.reserve_agent_permitted_volume(key_id, 1, 0.3, 1.0))
                except Exception as error:  # noqa: BLE001 - any error is a failure here
                    errors.append(repr(error))

            threads = [threading.Thread(target=worker) for _ in range(16)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            self.assertEqual(errors, [])
            self.assertEqual(results.count(True), 3)
            self.assertAlmostEqual(tracker.get_agent_permitted_volume(key_id, 1), 0.9)


class TestApplyAgentPolicyUnit(unittest.TestCase):

    def _result(self, decision="ALLOW"):
        return {"gateway_status": "PERMITTED", "recommended_action": "x", "human_approval_required": False,
                "security_report": {"decision": decision, "risk_score": 0, "reasons": []}}

    def test_none_policy_is_identity(self):
        result = self._result()
        self.assertIs(apply_agent_policy(result, {"amount": 1}, None, lambda a: True), result)

    def test_reserve_only_called_for_allow(self):
        calls = []
        apply_agent_policy(self._result("REQUIRE_CONFIRMATION"), {"amount": 1, "network": "near"},
                           {"daily_limit": 5}, lambda a: calls.append(a) or True)
        self.assertEqual(calls, [])
        apply_agent_policy(self._result("ALLOW"), {"amount": 1, "network": "near"},
                           {"daily_limit": 5}, lambda a: calls.append(a) or True)
        self.assertEqual(calls, [1])


if __name__ == "__main__":
    unittest.main()
