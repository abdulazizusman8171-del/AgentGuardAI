"""End-to-end cross-user and cross-organization isolation tests.

Unlike the organization unit tests, nothing here patches
``require_organization_access`` or ``require_csrf``: every request goes through
real sessions, real CSRF tokens and the real membership checks, with a second
user actively trying to reach the first user's resources by ID.
"""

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
from app.wallet_behavior_analyzer import analyze_wallet_behavior
from app.workflow import TransactionWorkflow

PASSWORD = "IsolationPassword123!"


def _behavior_report(account="alice.near"):
    analysis = {
        "analysis_type": "deterministic_near_transaction_analysis",
        "network": "mainnet",
        "transaction_hash": "E" * 44,
        "finality": "FINAL",
        "investigation_complete": True,
        "involved_accounts": [account, "market.near"],
        "findings": [],
        "receipt_summary": {"total": 0, "successful": 0, "failed": 0, "unknown": 0, "unresolved": 0},
        "contract_interactions": [],
    }
    return analyze_wallet_behavior(account, [analysis])


class TestCrossUserIsolation(unittest.TestCase):

    def setUp(self):
        os.environ["AGENTGUARD_COOKIE_SECURE"] = "false"
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tracker = SQLiteTransactionTracker(Path(self.temp_dir.name) / "isolation.db")
        api.tracker = self.tracker
        api.approval_manager = ApprovalManager(storage=self.tracker, approval_lifetime=300)
        api.BLOCKED_RECIPIENTS = []
        api.workflow = TransactionWorkflow(transaction_tracker=self.tracker, blocked_recipients=[])
        self.clients = []
        self.alice, self.alice_id = self._login("alice@example.com")
        self.mallory, self.mallory_id = self._login("mallory@example.com")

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
        response = client.post("/auth/login", json={"email": email, "password": PASSWORD})
        self.assertEqual(response.status_code, 200, response.text)
        return client, user_id

    @staticmethod
    def _csrf(client, extra=None):
        headers = {"X-CSRF-Token": client.cookies.get("agentguard_csrf")}
        headers.update(extra or {})
        return headers

    # ------------------------------------------------------------------
    # Wallet behaviour investigations
    # ------------------------------------------------------------------

    def test_behavior_report_cannot_be_read_by_id_from_another_user(self):
        report_id = self.tracker.save_wallet_behavior_report(
            "alice.near", "mainnet", _behavior_report(), owner_user_id=self.alice_id
        )
        self.assertEqual(self.alice.get(f"/near/behavior/report/{report_id}").status_code, 200)
        response = self.mallory.get(f"/near/behavior/report/{report_id}")
        self.assertEqual(response.status_code, 404)
        self.assertNotIn("alice.near", response.text)

    def test_behavior_compare_cannot_mix_in_another_users_report(self):
        alice_report = self.tracker.save_wallet_behavior_report(
            "alice.near", "mainnet", _behavior_report(), owner_user_id=self.alice_id
        )
        mallory_report = self.tracker.save_wallet_behavior_report(
            "alice.near", "mainnet", _behavior_report(), owner_user_id=self.mallory_id
        )
        response = self.mallory.get(
            f"/near/behavior/history/compare?first_id={mallory_report}&second_id={alice_report}"
        )
        self.assertEqual(response.status_code, 404)

    def test_behavior_history_lists_only_own_reports(self):
        self.tracker.save_wallet_behavior_report(
            "alice.near", "mainnet", _behavior_report(), owner_user_id=self.alice_id
        )
        response = self.mallory.get("/near/accounts/alice.near/behavior/history")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('"id"', response.text.replace('"history":[]', ""))

    def test_behavior_investigation_requires_csrf_token(self):
        response = self.alice.post(
            "/near/accounts/alice.near/behavior",
            json={"transactions": [{"transaction_hash": "E" * 44, "sender_account_id": "alice.near"}]},
        )
        self.assertEqual(response.status_code, 403)

    # ------------------------------------------------------------------
    # Developer API keys
    # ------------------------------------------------------------------

    def test_api_key_cannot_be_revoked_or_listed_by_another_user(self):
        created = self.alice.post(
            "/developer/api-keys", json={"name": "alice-key"}, headers=self._csrf(self.alice)
        )
        self.assertEqual(created.status_code, 200, created.text)
        listing = self.alice.get("/developer/api-keys").json()
        key_id = listing["api_keys"][0]["id"]

        attack = self.mallory.delete(f"/developer/api-keys/{key_id}", headers=self._csrf(self.mallory))
        self.assertEqual(attack.status_code, 404)
        self.assertNotIn("alice-key", self.mallory.get("/developer/api-keys").text)
        still_active = self.alice.get("/developer/api-keys").json()["api_keys"][0]
        self.assertIsNone(still_active.get("revoked_at"))

    def test_api_key_revocation_requires_csrf_token(self):
        self.alice.post("/developer/api-keys", json={"name": "k"}, headers=self._csrf(self.alice))
        key_id = self.alice.get("/developer/api-keys").json()["api_keys"][0]["id"]
        response = self.alice.delete(f"/developer/api-keys/{key_id}")
        self.assertEqual(response.status_code, 403)

    # ------------------------------------------------------------------
    # Approvals
    # ------------------------------------------------------------------

    def _unknown_transaction(self, tx_id="iso-tx-1"):
        return {
            "transaction_id": tx_id,
            "network": "near",
            "amount": 0.5,
            "recipient_address": "unknown-recipient.near",
        }

    def test_approval_cannot_be_approved_or_consumed_by_another_user(self):
        alice_key = self.alice.post("/auth/approval-key", headers=self._csrf(self.alice)).json()["approval_key"]
        mallory_key = self.mallory.post("/auth/approval-key", headers=self._csrf(self.mallory)).json()["approval_key"]
        transaction = self._unknown_transaction()

        created = self.alice.post("/approvals", json=transaction, headers=self._csrf(self.alice))
        self.assertEqual(created.status_code, 200, created.text)
        if not created.json().get("approval_required"):
            self.skipTest("Engine did not require approval for this transaction")
        approval_id = created.json()["approval"]["approval_id"]

        approve = self.mallory.post(
            f"/approvals/{approval_id}/approve",
            json=transaction,
            headers=self._csrf(self.mallory, {"X-Approval-Key": mallory_key}),
        )
        # The API reports refusals in the body; status 200 with approved=False is a denial.
        self.assertFalse(approve.json().get("approved"), "another user approved Alice's transaction")
        self.assertIn("not found", approve.json().get("message", "").lower())

        consume = self.mallory.post(
            "/process",
            json={**transaction, "approval_id": approval_id},
            headers=self._csrf(self.mallory, {"X-Approval-Key": mallory_key}),
        )
        if consume.status_code == 200:
            self.assertNotEqual(consume.json()["execution_result"]["status"], "EXECUTED")

        alice_list = self.alice.get("/approvals", headers={"X-Approval-Key": alice_key}).json()["approvals"]
        self.assertEqual(alice_list[0]["status"], "PENDING")
        self.assertEqual(
            self.mallory.get("/approvals", headers={"X-Approval-Key": mallory_key}).json()["approvals"], []
        )

    def test_approval_key_of_one_user_does_not_unlock_another(self):
        alice_key = self.alice.post("/auth/approval-key", headers=self._csrf(self.alice)).json()["approval_key"]
        self.mallory.post("/auth/approval-key", headers=self._csrf(self.mallory))
        response = self.mallory.get("/approvals", headers={"X-Approval-Key": alice_key})
        self.assertEqual(response.status_code, 401)

    # ------------------------------------------------------------------
    # Organizations (real membership checks, nothing patched)
    # ------------------------------------------------------------------

    def _create_org(self, client, name="Alice Org"):
        response = client.post("/organizations", json={"name": name}, headers=self._csrf(client))
        self.assertIn(response.status_code, (200, 201), response.text)
        body = response.json()
        org = body.get("organization", body)
        return org.get("id") or org.get("organization_id")

    def test_non_member_cannot_see_or_manage_organization(self):
        org_id = self._create_org(self.alice)
        self.assertEqual(self.alice.get(f"/organizations/{org_id}").status_code, 200)

        self.assertEqual(self.mallory.get(f"/organizations/{org_id}").status_code, 404)
        self.assertEqual(self.mallory.get(f"/organizations/{org_id}/members").status_code, 404)
        invite = self.mallory.post(
            f"/organizations/{org_id}/invitations",
            json={"email": "evil@example.com", "role": "ADMINISTRATOR"},
            headers=self._csrf(self.mallory),
        )
        self.assertEqual(invite.status_code, 404)
        remove = self.mallory.delete(
            f"/organizations/{org_id}/members/{self.alice_id}", headers=self._csrf(self.mallory)
        )
        self.assertEqual(remove.status_code, 404)
        suspend = self.mallory.post(
            f"/organizations/{org_id}/members/{self.alice_id}/suspend", headers=self._csrf(self.mallory)
        )
        self.assertEqual(suspend.status_code, 404)
        self.assertNotIn("Alice Org", self.mallory.get("/organizations").text)

    def test_developer_member_cannot_escalate_or_manage_members(self):
        org_id = self._create_org(self.alice)
        now = int(time.time())
        self.tracker.add_organization_member(org_id, self.alice_id, self.mallory_id, "DEVELOPER", now)
        self.assertEqual(self.mallory.get(f"/organizations/{org_id}").status_code, 200)

        invite = self.mallory.post(
            f"/organizations/{org_id}/invitations",
            json={"email": "accomplice@example.com", "role": "ADMINISTRATOR"},
            headers=self._csrf(self.mallory),
        )
        self.assertEqual(invite.status_code, 403)
        for path in (
            f"/organizations/{org_id}/members/{self.alice_id}/suspend",
        ):
            self.assertEqual(self.mallory.post(path, headers=self._csrf(self.mallory)).status_code, 403)
        remove_owner = self.mallory.delete(
            f"/organizations/{org_id}/members/{self.alice_id}", headers=self._csrf(self.mallory)
        )
        self.assertEqual(remove_owner.status_code, 403)

    def test_suspended_member_loses_access_immediately(self):
        org_id = self._create_org(self.alice)
        now = int(time.time())
        self.tracker.add_organization_member(org_id, self.alice_id, self.mallory_id, "DEVELOPER", now)
        self.assertEqual(self.mallory.get(f"/organizations/{org_id}").status_code, 200)
        suspend = self.alice.post(
            f"/organizations/{org_id}/members/{self.mallory_id}/suspend", headers=self._csrf(self.alice)
        )
        self.assertEqual(suspend.status_code, 200, suspend.text)
        self.assertEqual(self.mallory.get(f"/organizations/{org_id}").status_code, 404)
        self.assertEqual(self.mallory.get(f"/organizations/{org_id}/members").status_code, 404)

    def test_member_of_one_org_cannot_reach_another_org(self):
        alice_org = self._create_org(self.alice, "Alice Org")
        self._create_org(self.mallory, "Mallory Org")
        self.assertEqual(self.mallory.get(f"/organizations/{alice_org}/members").status_code, 404)

    def test_organization_changes_require_csrf_token(self):
        org_id = self._create_org(self.alice)
        response = self.alice.post(
            f"/organizations/{org_id}/invitations",
            json={"email": "new@example.com", "role": "DEVELOPER"},
        )
        self.assertEqual(response.status_code, 403)

    # ------------------------------------------------------------------
    # Admin control center
    # ------------------------------------------------------------------

    def test_admin_routes_fail_closed_without_allowlist(self):
        previous = os.environ.pop("AGENTGUARD_ADMIN_EMAILS", None)
        try:
            self.assertEqual(self.alice.get("/admin/api/overview").status_code, 403)
            self.assertEqual(self.alice.get("/admin/control-center").status_code, 403)
        finally:
            if previous is not None:
                os.environ["AGENTGUARD_ADMIN_EMAILS"] = previous

    def test_admin_allowlist_admits_only_listed_user(self):
        previous = os.environ.get("AGENTGUARD_ADMIN_EMAILS")
        os.environ["AGENTGUARD_ADMIN_EMAILS"] = "alice@example.com"
        try:
            self.assertEqual(self.alice.get("/admin/api/overview").status_code, 200)
            self.assertEqual(self.mallory.get("/admin/api/overview").status_code, 403)
            anonymous = TestClient(api.app)
            self.clients.append(anonymous)
            self.assertEqual(anonymous.get("/admin/api/overview").status_code, 401)
        finally:
            if previous is None:
                os.environ.pop("AGENTGUARD_ADMIN_EMAILS", None)
            else:
                os.environ["AGENTGUARD_ADMIN_EMAILS"] = previous


if __name__ == "__main__":
    unittest.main()
