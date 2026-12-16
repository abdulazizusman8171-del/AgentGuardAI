"""Finding F-1: recipient trust is decided by the server, never by the caller."""

import os
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import api
from app.approval import ApprovalManager
from app.auth import hash_password
from app.storage import SQLiteTransactionTracker
from app.workflow import TransactionWorkflow

PASSWORD = "TrustPassword123!"
TRUSTED = "bob.near"
STRANGER = "drainer-contract.near"


class TestServerSideRecipientTrust(unittest.TestCase):

    def setUp(self):
        os.environ["AGENTGUARD_COOKIE_SECURE"] = "false"
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tracker = SQLiteTransactionTracker(Path(self.temp_dir.name) / "trust.db")
        api.tracker = self.tracker
        api.approval_manager = ApprovalManager(storage=self.tracker, approval_lifetime=300)
        api.BLOCKED_RECIPIENTS = []
        api.workflow = TransactionWorkflow(transaction_tracker=self.tracker, blocked_recipients=[])
        self.clients = []
        self.alice, self.alice_id = self._login("alice-trust@example.com")
        self.mallory, self.mallory_id = self._login("mallory-trust@example.com")
        self._counter = 0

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

    def _tx(self, recipient, claimed_known=True, amount=0.5):
        self._counter += 1
        return {
            "transaction_id": f"trust-{self._counter}",
            "network": "near",
            "amount": amount,
            "recipient_address": recipient,
            "recipient_known": claimed_known,
        }

    def _decision(self, response):
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["security_report"]["decision"]

    def _trust(self, client, recipient=TRUSTED):
        response = client.post(
            "/trusted-recipients",
            json={"network": "near", "recipient_address": recipient, "label": "Bob"},
            headers=self._csrf(client),
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["id"]

    def _api_key(self, client):
        created = client.post("/developer/api-keys", json={"name": "agent"}, headers=self._csrf(client))
        self.assertEqual(created.status_code, 200, created.text)
        body = created.json()
        return body.get("api_key") or body.get("key") or body["raw_key"]

    # --- the attack from the evaluation dataset (M11-M13) ----------------------

    def test_self_asserted_trust_is_ignored_for_logged_in_user(self):
        response = self.alice.post("/intelligence", json=self._tx(STRANGER, claimed_known=True))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self._decision(response), "REQUIRE_CONFIRMATION")

    def test_self_asserted_trust_is_ignored_for_ai_agent(self):
        key = self._api_key(self.alice)
        response = self.clients[0].post(
            "/agent/inspect", json=self._tx(STRANGER, claimed_known=True), headers={"X-API-Key": key}
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotEqual(response.json()["security_report"]["decision"], "ALLOW")

    def test_compromised_agent_cannot_execute_to_untrusted_address(self):
        response = self.alice.post(
            "/process", json=self._tx(STRANGER, claimed_known=True), headers=self._csrf(self.alice)
        )
        # Untrusted recipient -> human approval required, so nothing executes.
        if response.status_code == 200:
            self.assertNotEqual(response.json()["execution_result"]["status"], "EXECUTED")
        else:
            self.assertEqual(response.status_code, 401, response.text)
            self.assertIn("Approval Key", response.text)

    def test_anonymous_callers_can_never_assert_trust(self):
        anonymous = TestClient(api.app)
        self.clients.append(anonymous)
        response = anonymous.post("/evaluate", json=self._tx(TRUSTED, claimed_known=True))
        self.assertEqual(response.json()["decision"], "REQUIRE_CONFIRMATION")

    # --- legitimate use -------------------------------------------------------

    def test_server_trusted_recipient_is_allowed(self):
        self._trust(self.alice)
        response = self.alice.post("/intelligence", json=self._tx(TRUSTED, claimed_known=False))
        self.assertEqual(self._decision(response), "ALLOW")

    def test_agent_inherits_key_owners_trusted_list(self):
        self._trust(self.alice)
        key = self._api_key(self.alice)
        anonymous = TestClient(api.app)
        self.clients.append(anonymous)
        response = anonymous.post(
            "/agent/inspect", json=self._tx(TRUSTED, claimed_known=False), headers={"X-API-Key": key}
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["security_report"]["decision"], "ALLOW")

    def test_trust_is_case_insensitive_and_trimmed(self):
        self._trust(self.alice, "  Bob.NEAR ")
        response = self.alice.post("/intelligence", json=self._tx("bob.near", claimed_known=False))
        self.assertEqual(self._decision(response), "ALLOW")

    def test_limits_still_apply_to_trusted_recipients(self):
        self._trust(self.alice)
        response = self.alice.post("/intelligence", json=self._tx(TRUSTED, amount=50))
        self.assertEqual(self._decision(response), "BLOCK")

    def test_removing_trust_takes_effect_immediately(self):
        recipient_id = self._trust(self.alice)
        delete = self.alice.delete(f"/trusted-recipients/{recipient_id}", headers=self._csrf(self.alice))
        self.assertEqual(delete.status_code, 200)
        response = self.alice.post("/intelligence", json=self._tx(TRUSTED))
        self.assertEqual(self._decision(response), "REQUIRE_CONFIRMATION")

    # --- isolation and request protection ------------------------------------

    def test_one_users_trusted_list_does_not_apply_to_another(self):
        self._trust(self.alice)
        response = self.mallory.post("/intelligence", json=self._tx(TRUSTED))
        self.assertEqual(self._decision(response), "REQUIRE_CONFIRMATION")
        self.assertEqual(self.mallory.get("/trusted-recipients").json()["trusted_recipients"], [])

    def test_cannot_delete_another_users_trusted_recipient(self):
        recipient_id = self._trust(self.alice)
        attack = self.mallory.delete(f"/trusted-recipients/{recipient_id}", headers=self._csrf(self.mallory))
        self.assertEqual(attack.status_code, 404)
        self.assertEqual(len(self.alice.get("/trusted-recipients").json()["trusted_recipients"]), 1)

    def test_trusted_list_requires_login_and_csrf(self):
        anonymous = TestClient(api.app)
        self.clients.append(anonymous)
        self.assertEqual(anonymous.get("/trusted-recipients").status_code, 401)
        no_csrf = self.alice.post("/trusted-recipients", json={"network": "near", "recipient_address": TRUSTED})
        self.assertEqual(no_csrf.status_code, 403)

    def test_invalid_recipient_address_rejected(self):
        response = self.alice.post(
            "/trusted-recipients",
            json={"network": "ethereum", "recipient_address": "not-an-address"},
            headers=self._csrf(self.alice),
        )
        self.assertEqual(response.status_code, 400)

    def test_approval_flow_still_works_for_untrusted_recipient(self):
        key = self.alice.post("/auth/approval-key", headers=self._csrf(self.alice)).json()["approval_key"]
        tx = self._tx(STRANGER, claimed_known=True)
        created = self.alice.post("/approvals", json=tx, headers=self._csrf(self.alice))
        self.assertTrue(created.json()["approval_required"], created.text)
        approval_id = created.json()["approval"]["approval_id"]
        headers = {**self._csrf(self.alice), "X-Approval-Key": key}
        approved = self.alice.post(f"/approvals/{approval_id}/approve", json=tx, headers=headers)
        self.assertTrue(approved.json().get("approved"), approved.text)
        processed = self.alice.post("/process", json={**tx, "approval_id": approval_id}, headers=headers)
        self.assertEqual(processed.json()["execution_result"]["status"], "EXECUTED", processed.text)


if __name__ == "__main__":
    unittest.main()
