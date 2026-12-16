import time
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from fastapi.testclient import TestClient

import app.api as api
from app.approval import ApprovalManager
from app.storage import SQLiteTransactionTracker
from app.workflow import TransactionWorkflow
from app.near_client import NearRPCError
from app.near_market import NearMarketError


class TestAgentGuardAPI(unittest.TestCase):

    def setUp(self):
        api._near_market_cache.update({
            "data": None,
            "fetched_at": None
        })

        api._near_large_buys_cache.update({
            "data": None,
            "fetched_at": None
        })

        self.temp_dir = tempfile.TemporaryDirectory()
        database = Path(self.temp_dir.name) / "api_test.db"

        self.tracker = SQLiteTransactionTracker(database)

        api.tracker = self.tracker
        api.approval_manager = ApprovalManager(
            storage=self.tracker,
            approval_lifetime=300
        )
        api.BLOCKED_RECIPIENTS = []
        api.workflow = TransactionWorkflow(
            transaction_tracker=self.tracker,
            blocked_recipients=[]
        )

        import os, time
        from app.auth import hash_password, hash_token
        os.environ["AGENTGUARD_COOKIE_SECURE"] = "false"
        self.client = TestClient(api.app)
        password_hash, password_salt = hash_password("TestPassword123!")
        self.user_id = self.tracker.create_user("api-tests@example.com", password_hash, password_salt, int(time.time()))
        self.tracker.verify_user_email(self.user_id, int(time.time()))
        login = self.client.post("/auth/login", json={"email": "api-tests@example.com", "password": "TestPassword123!"})
        self.assertEqual(login.status_code, 200)
        # Recipient trust is server-side (finding F-1): the test user trusts the safe recipient.
        self.tracker.add_trusted_recipient(
            self.user_id, "ethereum", "0x1234567890abcdef1234567890abcdef12345678", "Safe recipient", int(time.time())
        )
        self.csrf_headers = {"X-CSRF-Token": self.client.cookies.get("agentguard_csrf")}
        key_response = self.client.post("/auth/approval-key", headers=self.csrf_headers)
        self.assertEqual(key_response.status_code, 200)
        self.approval_key = key_response.json()["approval_key"]
        self.approval_headers = {**self.csrf_headers, "X-Approval-Key": self.approval_key}

        from app.auth import generate_session_token
        self.agent_api_key = "ag_live_" + generate_session_token()
        self.tracker.create_developer_api_key(
            self.user_id,
            "API test key",
            hash_token(self.agent_api_key),
            self.agent_api_key[:16],
            int(time.time())
        )
        self.agent_headers = {"X-API-Key": self.agent_api_key}

        self.safe_transaction = {
            "transaction_id": "api-safe-001",
            "amount": 0.1,
            "network": "ethereum",
            "recipient_address": "0x1234567890abcdef1234567890abcdef12345678",
            "recipient_known": True,
            "new_contract": False,
            "unlimited_approval": False
        }

        self.unknown_transaction = {
            "transaction_id": "api-unknown-001",
            "amount": 0.1,
            "network": "ethereum",
            "recipient_address": "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd",
            "recipient_known": False,
            "new_contract": False,
            "unlimited_approval": False
        }

    def tearDown(self):
        self.temp_dir.cleanup()
    def test_dashboard_homepage(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn("AgentGuardAI | Security Infrastructure", response.text)
        self.assertIn("Inspect a proposed transaction before it reaches execution.", response.text)
        self.assertIn("Transaction Protection", response.text)
        self.assertIn("AccessShield", response.text)
        self.assertIn("PUBLIC BETA", response.text)

    def test_dashboard_css(self):
        response = self.client.get("/static/styles.css")

        self.assertEqual(response.status_code, 200)
        self.assertIn("body", response.text)

    def test_dashboard_javascript(self):
        response = self.client.get("/static/app.js")

        self.assertEqual(response.status_code, 200)
        self.assertIn("/intelligence", response.text)
    def test_health_endpoint(self):
        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "healthy")

    def test_evaluate_ignores_caller_asserted_recipient_trust(self):
        # /evaluate is public and has no user, so a caller's recipient_known=True
        # claim is ignored and the recipient is treated as unknown (finding F-1).
        response = self.client.post(
            "/evaluate",
            json=self.safe_transaction
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["decision"], "REQUIRE_CONFIRMATION")
        self.assertIn("Recipient is not recognized", response.json()["reasons"])

    def test_evaluate_invalid_transaction(self):
        transaction = self.safe_transaction.copy()
        transaction["amount"] = "invalid"

        response = self.client.post(
            "/evaluate",
            json=transaction
        )

        self.assertEqual(response.status_code, 400)

    def test_safe_transaction_does_not_require_approval(self):
        response = self.client.post(
            "/approvals",
            json=self.safe_transaction
        )

        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["approval_required"])

    def test_unknown_recipient_creates_approval(self):
        response = self.client.post(
            "/approvals",
            json=self.unknown_transaction,
            headers=self.csrf_headers
        )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["approval_required"])
        self.assertEqual(
            response.json()["approval"]["status"],
            "PENDING"
        )

    def test_approval_and_transaction_execution(self):
        create_response = self.client.post(
            "/approvals",
            json=self.unknown_transaction,
            headers=self.csrf_headers
        )

        approval_id = (
            create_response.json()["approval"]["approval_id"]
        )

        approve_response = self.client.post(
            f"/approvals/{approval_id}/approve",
            json=self.unknown_transaction,
            headers=self.approval_headers
        )

        self.assertTrue(approve_response.json()["approved"])

        process_payload = self.unknown_transaction.copy()
        process_payload["approval_id"] = approval_id

        process_response = self.client.post(
            "/process",
            json=process_payload,
            headers=self.approval_headers
        )

        self.assertEqual(process_response.status_code, 200)
        self.assertEqual(
            process_response.json()["execution_result"]["status"],
            "EXECUTED"
        )

    def test_modified_transaction_cannot_be_approved(self):
        create_response = self.client.post(
            "/approvals",
            json=self.unknown_transaction,
            headers=self.csrf_headers
        )

        approval_id = (
            create_response.json()["approval"]["approval_id"]
        )

        modified_transaction = self.unknown_transaction.copy()
        modified_transaction["amount"] = 0.2

        response = self.client.post(
            f"/approvals/{approval_id}/approve",
            json=modified_transaction,
            headers=self.approval_headers
        )

        self.assertFalse(response.json()["approved"])
        self.assertIn("modified", response.json()["message"].lower())

    def test_client_cannot_supply_confirmation(self):
        payload = self.safe_transaction.copy()
        payload["confirmed"] = True

        response = self.client.post(
            "/process",
            json=payload
        )

        self.assertEqual(response.status_code, 400)

    def test_unknown_recipient_waits_for_confirmation(self):
        response = self.client.post(
            "/process",
            json=self.unknown_transaction,
            headers=self.approval_headers
        )
        self.assertEqual(response.status_code, 403)
        self.assertIn("approval ID is required", response.json()["detail"])

    def test_safe_transaction_executes(self):
        response = self.client.post(
            "/process",
            json=self.safe_transaction
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["execution_result"]["status"],
            "EXECUTED"
        )

    def test_duplicate_transaction_is_blocked(self):
        self.client.post(
            "/process",
            json=self.safe_transaction
        )

        response = self.client.post(
            "/process",
            json=self.safe_transaction
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["security_report"]["decision"],
            "BLOCK"
        )
        self.assertEqual(
            response.json()["execution_result"]["status"],
            "BLOCKED"
        )

    @patch("app.api.NearRPCClient")
    def test_near_account_lookup(self, mock_client):

        mock_client.return_value.get_account.return_value = {
            "network": "mainnet",
            "account_id": "root.near",
            "balance_near": "5",
            "balance_yocto": str(5 * 10**24),
            "locked_near": "0",
            "locked_yocto": "0",
            "storage_usage": 100,
            "code_hash": "example",
            "block_height": 12345,
            "block_hash": "example-hash"
        }

        response = self.client.get(
            "/near/accounts/root.near"
        )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["success"])
        self.assertEqual(
            response.json()["data"]["balance_near"],
            "5"
        )

    @patch("app.api.NearRPCClient")
    def test_near_testnet_selection(self, mock_client):

        self.client.get(
            "/near/accounts/root.near?network=testnet"
        )

        mock_client.assert_called_once_with(
            network="testnet"
        )

    @patch("app.api.NearRPCClient")
    def test_near_invalid_account(self, mock_client):

        mock_client.return_value.get_account.side_effect = (
            ValueError("Invalid NEAR account ID")
        )

        response = self.client.get(
            "/near/accounts/invalid"
        )

        self.assertEqual(response.status_code, 400)

    @patch("app.api.NearRPCClient")
    def test_near_invalid_network(self, mock_client):

        mock_client.side_effect = ValueError(
            "Network must be mainnet or testnet"
        )

        response = self.client.get(
            "/near/accounts/root.near?network=invalid"
        )

        self.assertEqual(response.status_code, 400)

    @patch("app.api.NearRPCClient")
    def test_near_rpc_failure(self, mock_client):

        mock_client.return_value.get_account.side_effect = (
            NearRPCError("Unable to connect to NEAR RPC")
        )

        response = self.client.get(
            "/near/accounts/root.near"
        )

        self.assertEqual(response.status_code, 502)
    @patch("app.api.NearRPCClient")
    def test_near_access_keys_success(self, mock_client):
        mock_client.return_value.get_access_keys.return_value = {
            "network": "mainnet",
            "account_id": "alice.near",
            "total_keys": 2,
            "full_access_keys": 1,
            "restricted_keys": 1,
            "keys": [
                {
                    "public_key": "ed25519:ExampleKey",
                    "permission": "FullAccess"
                },
                {
                    "public_key": "ed25519:RestrictedKey",
                    "permission": "FunctionCall",
                    "receiver_id": "market.near",
                    "method_names": ["buy", "sell"],
                    "allowance": "100000000000000000000"
                }
            ],
            "data_status": "finalized"
        }

        response = self.client.get(
            "/near/accounts/alice.near/access-keys"
        )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["success"])
        self.assertEqual(
            response.json()["data"]["full_access_keys"],
            1
        )
        self.assertEqual(
            response.json()["data"]["restricted_keys"],
            1
        )

    @patch("app.api.NearRPCClient")
    def test_near_access_keys_invalid_account(self, mock_client):
        mock_client.return_value.get_access_keys.side_effect = (
            ValueError("Invalid NEAR account ID")
        )

        response = self.client.get(
            "/near/accounts/invalid/access-keys"
        )

        self.assertEqual(response.status_code, 400)

    @patch("app.api.NearRPCClient")
    def test_near_access_keys_rpc_failure(self, mock_client):
        mock_client.return_value.get_access_keys.side_effect = (
            NearRPCError("Unable to connect to NEAR RPC")
        )

        response = self.client.get(
            "/near/accounts/alice.near/access-keys"
        )

        self.assertEqual(response.status_code, 502)

    @patch("app.api.NearRPCClient")
    def test_near_transaction_lookup(self, mock_client):

        mock_client.return_value.get_transaction.return_value = {
            "network": "mainnet",
            "transaction_hash": "E" * 44,
            "final_execution_status": "FINAL",
            "status": {"SuccessValue": ""},
            "signer_id": "alice.near",
            "receiver_id": "bob.near",
            "actions": [{"Transfer": {"deposit": "1000"}}],
            "block_hash": "example-block",
            "gas_burnt": 1000,
            "tokens_burnt": "500",
            "logs": []
        }

        response = self.client.get(
            f"/near/transactions/{'E' * 44}"
            "?sender_account_id=alice.near"
        )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["success"])
        self.assertEqual(
            response.json()["data"]["signer_id"],
            "alice.near"
        )

    @patch("app.api.NearRPCClient")
    def test_near_transaction_analysis(self, mock_client):

        mock_client.return_value.get_transaction.return_value = {
            "network": "mainnet",
            "transaction_hash": "E" * 44,
            "final_execution_status": "FINAL",
            "status": {"SuccessValue": ""},
            "signer_id": "alice.near",
            "receiver_id": "market.near",
            "actions": [
                {
                    "DeployContract": {
                        "code": "example"
                    }
                }
            ],
            "receipts": [],
            "data_status": "finalized"
        }

        response = self.client.get(
            f"/near/transactions/{'E' * 44}/analysis"
            "?sender_account_id=alice.near"
        )

        self.assertEqual(response.status_code, 200)

        data = response.json()["data"]

        self.assertEqual(
            data["assessment"],
            "HIGH_IMPACT_ACTIONS_OBSERVED"
        )

        self.assertEqual(
            data["threat_verdict"],
            "NOT_DETERMINED"
        )

        self.assertEqual(
            data["findings"][0]["id"],
            "contract_deployment"
        )

        mock_client.return_value.get_transaction.assert_called_once_with(
            "E" * 44,
            "alice.near"
        )

    @patch("app.api.NearRPCClient")
    def test_near_transaction_analysis_rpc_failure(self, mock_client):

        mock_client.return_value.get_transaction.side_effect = (
            NearRPCError("Unable to connect to NEAR RPC")
        )

        response = self.client.get(
            f"/near/transactions/{'E' * 44}/analysis"
            "?sender_account_id=alice.near"
        )

        self.assertEqual(response.status_code, 502)


    @patch("app.api.NearRPCClient")
    def test_near_transaction_testnet_selection(self, mock_client):

        self.client.get(
            f"/near/transactions/{'E' * 44}"
            "?sender_account_id=alice.near&network=testnet"
        )

        mock_client.assert_called_once_with(network="testnet")

    @patch("app.api.NearRPCClient")
    def test_near_transaction_invalid_hash(self, mock_client):

        mock_client.return_value.get_transaction.side_effect = (
            ValueError("Invalid NEAR transaction hash")
        )

        response = self.client.get(
            "/near/transactions/invalid"
            "?sender_account_id=alice.near"
        )

        self.assertEqual(response.status_code, 400)

    @patch("app.api.NearRPCClient")
    def test_near_transaction_invalid_sender(self, mock_client):

        mock_client.return_value.get_transaction.side_effect = (
            ValueError("Invalid NEAR account ID")
        )

        response = self.client.get(
            f"/near/transactions/{'E' * 44}"
            "?sender_account_id=invalid"
        )

        self.assertEqual(response.status_code, 400)

    @patch("app.api.NearRPCClient")
    def test_near_transaction_invalid_network(self, mock_client):

        mock_client.side_effect = ValueError(
            "Network must be mainnet or testnet"
        )

        response = self.client.get(
            f"/near/transactions/{'E' * 44}"
            "?sender_account_id=alice.near&network=invalid"
        )

        self.assertEqual(response.status_code, 400)

    @patch("app.api.NearRPCClient")
    def test_near_transaction_rpc_failure(self, mock_client):

        mock_client.return_value.get_transaction.side_effect = (
            NearRPCError("Unable to connect to NEAR RPC")
        )

        response = self.client.get(
            f"/near/transactions/{'E' * 44}"
            "?sender_account_id=alice.near"
        )
        self.assertEqual(response.status_code, 502)
    def test_intelligence_safe_transaction(self):
        response = self.client.post(
            "/intelligence",
            json=self.safe_transaction
        )

        self.assertEqual(response.status_code, 200)

        data = response.json()

        self.assertTrue(data["success"])
        self.assertEqual(
            data["intelligence"]["decision"],
            "ALLOW"
        )
        self.assertEqual(
            data["intelligence"]["findings"],
            []
        )

    def test_intelligence_unlimited_approval(self):
        transaction = self.safe_transaction.copy()
        transaction["unlimited_approval"] = True

        response = self.client.post(
            "/intelligence",
            json=transaction
        )

        self.assertEqual(response.status_code, 200)

        data = response.json()

        self.assertEqual(
            data["intelligence"]["findings"][0]["severity"],
            "CRITICAL"
        )

    def test_intelligence_invalid_transaction(self):
        transaction = self.safe_transaction.copy()
        transaction["amount"] = "invalid"

        response = self.client.post(
            "/intelligence",
            json=transaction
        )
        self.assertEqual(response.status_code,400)

    def test_transaction_history_empty(self):
        response = self.client.get("/transactions/history")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["success"])
        self.assertEqual(response.json()["transactions"], [])

    def test_transaction_history_after_execution(self):
        self.client.post(
            "/process",
            json=self.safe_transaction
        )

        response = self.client.get("/transactions/history")

        self.assertEqual(response.status_code, 200)

        transactions = response.json()["transactions"]

        self.assertEqual(len(transactions), 1)
        self.assertEqual(
            transactions[0]["transaction_id"],
            self.safe_transaction["transaction_id"]
        )
        self.assertEqual(
            transactions[0]["execution_status"],
            "EXECUTED"
        )
        self.assertEqual(
            transactions[0]["decision"],
            "ALLOW"
        )
        self.assertEqual(len(transactions), 1)

    def test_intelligence_assessment_is_saved(self):
        response = self.client.post(
            "/intelligence",
            json=self.safe_transaction
        )

        self.assertEqual(response.status_code, 200)

        history = self.client.get("/transactions/history").json()["transactions"]

        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["decision"], "ALLOW")
        self.assertEqual(history[0]["execution_status"], "NOT_EXECUTED")
        self.assertEqual(history[0]["risk_score"], 0)

    def test_blocked_transaction_assessment_is_saved(self):
        blocked_transaction = self.safe_transaction.copy()
        blocked_transaction["amount"] = 3

        response = self.client.post(
            "/process",
            json=blocked_transaction
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["execution_result"]["status"],
            "BLOCKED"
        )

        history = self.client.get("/transactions/history").json()["transactions"]

        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["decision"], "BLOCK")
        self.assertEqual(history[0]["execution_status"], "BLOCKED")

    def test_pending_confirmation_assessment_is_saved(self):
        response = self.client.post(
            "/process",
            json=self.unknown_transaction,
            headers=self.approval_headers
        )

        self.assertEqual(response.status_code, 403)
        self.assertIn("approval ID is required", response.json()["detail"])
        history = self.client.get("/transactions/history").json()["transactions"]
        self.assertEqual(history[0]["execution_status"], "APPROVAL_REQUIRED")


    def test_failed_execution_assessment_is_saved(self):
        transaction = self.safe_transaction.copy()
        transaction["simulated_success"] = False

        response = self.client.post(
            "/process",
            json=transaction
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["execution_result"]["status"],
            "FAILED"
        )

        history = self.client.get(
            "/transactions/history"
        ).json()["transactions"]

        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["decision"], "ALLOW")
        self.assertEqual(history[0]["execution_status"], "FAILED")


    def test_simulated_transaction_never_gets_explorer_link_from_payload_hash(self):
        transaction = self.safe_transaction.copy()
        transaction["transaction_hash"] = "0x" + "a" * 64

        response = self.client.post("/process", json=transaction)
        self.assertEqual(response.status_code, 200)

        history_response = self.client.get("/transactions/history")
        self.assertEqual(history_response.status_code, 200)

        item = history_response.json()["transactions"][0]
        self.assertIsNone(item["transaction_hash"])
        self.assertIsNone(item["explorer_url"])

    def test_explorer_resolver_supports_bnb_testnet(self):
        tx_hash = "0x" + "a" * 64

        url = api._resolve_transaction_explorer(
            "bsc",
            97,
            tx_hash,
        )

        self.assertEqual(
            url,
            "https://testnet.bscscan.com/tx/" + tx_hash,
        )

    def test_explorer_resolver_rejects_invalid_hash_and_chain(self):
        self.assertIsNone(
            api._resolve_transaction_explorer(
                "bsc",
                97,
                "not-a-valid-hash",
            )
        )

        self.assertIsNone(
            api._resolve_transaction_explorer(
                "unknown",
                999999,
                "0x" + "a" * 64,
            )
        )


    def test_transaction_history_requires_authentication(self):
        anonymous = TestClient(api.app)
        try:
            response = anonymous.get("/transactions/history")
            self.assertEqual(response.status_code, 401)
        finally:
            anonymous.close()

    def test_transaction_history_isolated_by_owner(self):
        import time
        from app.auth import hash_password

        password_hash, password_salt = hash_password(
            "OtherUserPassword123!"
        )

        other_id = self.tracker.create_user(
            "transaction-owner@example.com",
            password_hash,
            password_salt,
            int(time.time())
        )
        self.tracker.verify_user_email(other_id, int(time.time()))

        other_client = TestClient(api.app)

        try:
            login = other_client.post(
                "/auth/login",
                json={
                    "email": "transaction-owner@example.com",
                    "password": "OtherUserPassword123!"
                }
            )
            self.assertEqual(login.status_code, 200)

            own_transaction = self.safe_transaction.copy()
            own_transaction["transaction_id"] = "owner-a-history-001"

            other_transaction = self.safe_transaction.copy()
            other_transaction["transaction_id"] = "owner-b-history-001"

            own_response = self.client.post(
                "/intelligence",
                json=own_transaction
            )
            other_response = other_client.post(
                "/intelligence",
                json=other_transaction
            )

            self.assertEqual(own_response.status_code, 200)
            self.assertEqual(other_response.status_code, 200)

            own_history = self.client.get(
                "/transactions/history"
            )
            other_history = other_client.get(
                "/transactions/history"
            )

            self.assertEqual(own_history.status_code, 200)
            self.assertEqual(other_history.status_code, 200)

            own_ids = {
                item["transaction_id"]
                for item in own_history.json()["transactions"]
            }
            other_ids = {
                item["transaction_id"]
                for item in other_history.json()["transactions"]
            }

            self.assertIn("owner-a-history-001", own_ids)
            self.assertNotIn("owner-b-history-001", own_ids)

            self.assertIn("owner-b-history-001", other_ids)
            self.assertNotIn("owner-a-history-001", other_ids)

        finally:
            other_client.close()

    def test_anonymous_assessment_hidden_from_private_history(self):
        anonymous = TestClient(api.app)

        try:
            transaction = self.safe_transaction.copy()
            transaction["transaction_id"] = "anonymous-history-001"

            response = anonymous.post(
                "/intelligence",
                json=transaction
            )

            self.assertEqual(response.status_code, 200)

            history = self.client.get(
                "/transactions/history"
            )

            self.assertEqual(history.status_code, 200)

            transaction_ids = {
                item["transaction_id"]
                for item in history.json()["transactions"]
            }

            self.assertNotIn("anonymous-history-001", transaction_ids)

        finally:
            anonymous.close()
    def test_list_pending_approvals(self):
        self.client.post(
            "/approvals",
            json=self.unknown_transaction,
            headers=self.csrf_headers
        )

        response = self.client.get("/approvals?status=PENDING", headers=self.approval_headers)

        self.assertEqual(response.status_code, 200)

        approvals = response.json()["approvals"]

        self.assertEqual(len(approvals), 1)
        self.assertEqual(approvals[0]["status"], "PENDING")

    def test_filter_approved_approvals(self):
        create_response = self.client.post(
            "/approvals",
            json=self.unknown_transaction,
            headers=self.csrf_headers
        )

        approval_id = (
            create_response.json()["approval"]["approval_id"]
        )

        self.client.post(
            f"/approvals/{approval_id}/approve",
            json=self.unknown_transaction,
            headers=self.approval_headers
        )

        response = self.client.get("/approvals?status=APPROVED", headers=self.approval_headers)

        self.assertEqual(response.status_code, 200)

        approvals = response.json()["approvals"]

        self.assertEqual(len(approvals), 1)
        self.assertEqual(approvals[0]["status"], "APPROVED")

    def test_approval_list_rejects_missing_and_wrong_keys(self):
        missing = self.client.get("/approvals")
        wrong = self.client.get(
            "/approvals",
            headers={"X-Approval-Key": "incorrect-key"}
        )

        self.assertEqual(missing.status_code, 401)
        self.assertEqual(wrong.status_code, 401)

    def test_approval_action_rejects_missing_and_wrong_keys(self):
        missing = self.client.post(
            "/approvals/test-id/approve",
            json=self.unknown_transaction,
            headers=self.csrf_headers
        )
        wrong = self.client.post(
            "/approvals/test-id/approve",
            json=self.unknown_transaction,
            headers={**self.csrf_headers, "X-Approval-Key": "incorrect-key"}
        )

        self.assertEqual(missing.status_code, 401)
        self.assertEqual(wrong.status_code, 401)

    def test_approval_routes_require_authenticated_personal_key(self):
        unauthenticated = TestClient(api.app)
        try:
            response = unauthenticated.get("/approvals")
            self.assertEqual(response.status_code, 401)
        finally:
            unauthenticated.close()

    def test_approval_list_isolated_between_users(self):
        created = self.client.post("/approvals", json=self.unknown_transaction, headers=self.csrf_headers)
        self.assertEqual(created.status_code, 200)
        import time
        from app.auth import hash_password
        password_hash, password_salt = hash_password("OtherUserPassword123!")
        other_id = self.tracker.create_user("other-user@example.com", password_hash, password_salt, int(time.time()))
        self.tracker.verify_user_email(other_id, int(time.time()))
        other_client = TestClient(api.app)
        try:
            login = other_client.post("/auth/login", json={"email": "other-user@example.com", "password": "OtherUserPassword123!"})
            self.assertEqual(login.status_code, 200)
            other_key_response = other_client.post("/auth/approval-key", headers={"X-CSRF-Token": other_client.cookies.get("agentguard_csrf")})
            other_key = other_key_response.json()["approval_key"]
            response = other_client.get("/approvals", headers={"X-Approval-Key": other_key})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["approvals"], [])
        finally:
            other_client.close()

    def test_invalid_approval_status_filter(self):
        response = self.client.get("/approvals?status=INVALID", headers=self.approval_headers)

        self.assertEqual(response.status_code, 400)

    @patch("app.api.NearMarketClient")
    def test_near_market_success(self, mock_client):

        mock_client.return_value.get_market_data.return_value = {
            "asset": "NEAR",
            "currency": "USD",
            "price": 2.50,
            "volume_24h": 15000000,
            "price_change_24h_percent": 4.5,
            "last_updated": "2026-11-10T12:00:00Z",
            "source": "CoinGecko"
        }

        response = self.client.get("/near/market")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["success"])
        self.assertEqual(
            response.json()["data"]["price"],
            2.50
        )

    @patch("app.api.NearMarketClient")
    def test_near_market_uses_fresh_cache(self, mock_client):
        cached_data = {
            "asset": "NEAR",
            "currency": "USD",
            "price": 2.50,
            "source": "CoinGecko"
        }

        api._near_market_cache.update({
            "data": cached_data,
            "fetched_at": api.time.monotonic()
        })

        response = self.client.get("/near/market")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"]["price"], 2.50)
        mock_client.assert_not_called()

    @patch("app.api.NearMarketClient")
    def test_near_market_uses_stale_cache_on_provider_failure(self, mock_client):
        cached_data = {
            "asset": "NEAR",
            "currency": "USD",
            "price": 2.50,
            "source": "CoinGecko"
        }

        api._near_market_cache.update({
            "data": cached_data,
            "fetched_at": api.time.monotonic() - 120
        })

        mock_client.return_value.get_market_data.side_effect = (
            NearMarketError("Market API HTTP error: 429")
        )

        response = self.client.get("/near/market")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"]["price"], 2.50)

    @patch("app.api.NearMarketClient")
    def test_near_market_provider_failure(self, mock_client):

        mock_client.return_value.get_market_data.side_effect = (
            NearMarketError("Market data unavailable")
        )

        response = self.client.get("/near/market")

        self.assertEqual(response.status_code, 502)

    @patch("app.api.NearMarketClient")
    def test_near_large_buys_success(self, mock_client):
        mock_client.return_value.get_large_buys.return_value = [{
            "asset": "NEAR",
            "direction": "BUY",
            "near_amount": 2000,
            "usd_value": 6000,
            "wallet": "example.near",
            "transaction_hash": "example_hash"
        }]

        response = self.client.get("/near/large-buys")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["success"])
        self.assertEqual(response.json()["source"], "GeckoTerminal")
        self.assertEqual(len(response.json()["data"]), 1)

    @patch("app.api.NearMarketClient")
    def test_near_large_buys_provider_failure(self, mock_client):
        mock_client.return_value.get_large_buys.side_effect = (
            NearMarketError("Trade data unavailable")
        )

        response = self.client.get("/near/large-buys")

        self.assertEqual(response.status_code, 502)


    @patch("app.api.NearMarketClient")
    def test_near_large_buys_uses_fresh_cache(self, mock_client):
        cached_data = [{
            "asset": "NEAR",
            "direction": "BUY",
            "near_amount": 100,
            "usd_value": 300,
            "wallet": "cached.near",
            "transaction_hash": "cached_hash"
        }]

        api._near_large_buys_cache.update({
            "data": cached_data,
            "fetched_at": api.time.monotonic()
        })

        response = self.client.get("/near/large-buys")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"], cached_data)
        mock_client.assert_not_called()

    @patch("app.api.NearMarketClient")
    def test_near_large_buys_uses_stale_cache_on_provider_failure(self, mock_client):
        cached_data = [{
            "asset": "NEAR",
            "direction": "BUY",
            "near_amount": 100,
            "usd_value": 300,
            "wallet": "cached.near",
            "transaction_hash": "cached_hash"
        }]

        api._near_large_buys_cache.update({
            "data": cached_data,
            "fetched_at": api.time.monotonic() - 120
        })

        mock_client.return_value.get_large_buys.side_effect = (
            NearMarketError("Trade data unavailable")
        )

        response = self.client.get("/near/large-buys")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"], cached_data)

    @patch("app.api.NearMarketClient")
    def test_near_large_buys_caches_empty_results(self, mock_client):
        api._near_large_buys_cache.update({
            "data": [],
            "fetched_at": api.time.monotonic()
        })

        response = self.client.get("/near/large-buys")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"], [])
        mock_client.assert_not_called()

    @patch("app.api.NearRPCClient")
    def test_near_network_activity_success(self, mock_client):
        mock_client.return_value.get_network_activity.return_value = {
            "network": "mainnet",
            "block_height": 123456,
            "block_hash": "example-block-hash",
            "block_producer": "validator.near",
            "block_timestamp": "2023-11-14T22:13:20+00:00",
            "shard_chunk_count": 2,
            "included_chunk_count": 1,
            "data_status": "finalized"
        }

        response = self.client.get("/near/network-activity")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["success"])
        self.assertEqual(
            response.json()["data"]["block_height"],
            123456
        )

    @patch("app.api.NearRPCClient")
    def test_near_network_activity_testnet(self, mock_client):
        self.client.get("/near/network-activity?network=testnet")

        mock_client.assert_called_once_with(network="testnet")

    @patch("app.api.NearRPCClient")
    def test_near_network_activity_invalid_network(self, mock_client):
        mock_client.side_effect = ValueError(
            "Network must be mainnet or testnet"
        )

        response = self.client.get(
            "/near/network-activity?network=invalid"
        )

        self.assertEqual(response.status_code, 400)

    @patch("app.api.NearRPCClient")
    def test_near_network_activity_rpc_failure(self, mock_client):
        mock_client.return_value.get_network_activity.side_effect = (
            NearRPCError("Unable to connect to NEAR RPC")
        )

        response = self.client.get("/near/network-activity")

        self.assertEqual(response.status_code, 502)


    def test_agent_inspect_permits_safe_transaction(self):
        response = self.client.post(
            "/agent/inspect",
            json=self.safe_transaction,
            headers=self.agent_headers
        )

        self.assertEqual(response.status_code, 200)
        data = response.json()

        self.assertEqual(data["gateway_status"], "PERMITTED")
        self.assertFalse(data["execution_performed"])
        self.assertFalse(data["transaction_signed"])
        self.assertFalse(data["transaction_broadcast"])

    def test_agent_inspect_requires_human_approval(self):
        response = self.client.post(
            "/agent/inspect",
            json=self.unknown_transaction,
            headers=self.agent_headers
        )

        self.assertEqual(response.status_code, 200)
        data = response.json()

        self.assertEqual(
            data["gateway_status"],
            "APPROVAL_REQUIRED"
        )
        self.assertTrue(data["human_approval_required"])
        self.assertFalse(data["execution_performed"])

    def test_agent_inspect_rejects_blocklisted_recipient(self):
        api.BLOCKED_RECIPIENTS = [
            self.safe_transaction["recipient_address"]
        ]

        response = self.client.post(
            "/agent/inspect",
            json=self.safe_transaction,
            headers=self.agent_headers
        )

        self.assertEqual(response.status_code, 200)
        data = response.json()

        self.assertEqual(data["gateway_status"], "REJECTED")
        self.assertFalse(data["execution_performed"])

    def test_agent_inspect_rejects_invalid_transaction(self):
        transaction = self.safe_transaction.copy()
        transaction["amount"] = "invalid"

        response = self.client.post(
            "/agent/inspect",
            json=transaction,
            headers=self.agent_headers
        )

        self.assertEqual(response.status_code, 400)



    def test_agent_inspect_rejects_missing_api_key(self):
        response = self.client.post(
            "/agent/inspect",
            json=self.safe_transaction
        )
        self.assertEqual(response.status_code, 401)

    def test_agent_inspect_rejects_invalid_api_key(self):
        response = self.client.post(
            "/agent/inspect",
            json=self.safe_transaction,
            headers={"X-API-Key": "ag_live_invalid"}
        )
        self.assertEqual(response.status_code, 401)

    def test_agent_inspect_rejects_revoked_api_key(self):
        from app.auth import hash_token

        record = self.tracker.get_developer_api_key(
            hash_token(self.agent_api_key)
        )
        self.tracker.revoke_developer_api_key(
            self.user_id, record["id"], int(time.time())
        )

        response = self.client.post(
            "/agent/inspect",
            json=self.safe_transaction,
            headers=self.agent_headers
        )
        self.assertEqual(response.status_code, 401)


    def test_agent_inspect_rejects_oversized_request(self):
        oversized_body = b"x" * (64 * 1024 + 1)

        response = self.client.post(
            "/agent/inspect",
            content=oversized_body,
            headers={
                "Content-Type": "application/json",
                **self.agent_headers
            }
        )

        self.assertEqual(response.status_code, 413)

    def test_agent_inspect_enforces_api_key_rate_limit(self):
        from app.auth import hash_token
        import app.final_security as final_security

        key = ("gateway_api_key", self.tracker.get_developer_api_key(
            hash_token(self.agent_api_key)
        )["id"])

        original_limit = final_security._GATEWAY_KEY_MAX_REQUESTS

        try:
            final_security._GATEWAY_ATTEMPTS[key].clear()
            final_security._GATEWAY_KEY_MAX_REQUESTS = 1

            first_response = self.client.post(
                "/agent/inspect",
                json=self.safe_transaction,
                headers=self.agent_headers
            )

            second_response = self.client.post(
                "/agent/inspect",
                json=self.safe_transaction,
                headers=self.agent_headers
            )

            self.assertEqual(first_response.status_code, 200)
            self.assertEqual(second_response.status_code, 429)

        finally:
            final_security._GATEWAY_KEY_MAX_REQUESTS = original_limit
            final_security._GATEWAY_ATTEMPTS[key].clear()

    # DEVELOPER ANALYTICS API TESTS

    def test_developer_analytics_records_successful_inspection(self):
        response = self.client.post(
            "/agent/inspect",
            json=self.safe_transaction,
            headers=self.agent_headers
        )

        self.assertEqual(response.status_code, 200)

        analytics_response = self.client.get("/developer/analytics")

        self.assertEqual(analytics_response.status_code, 200)

        analytics = analytics_response.json()["analytics"]
        summary = analytics["summary"]

        self.assertEqual(summary["total_events"], 1)
        self.assertEqual(summary["total_inspections"], 1)
        self.assertEqual(summary["permitted"], 1)

        event = analytics["recent_events"][0]
        self.assertEqual(event["event_type"], "INSPECTION")
        self.assertEqual(event["gateway_status"], "PERMITTED")
        self.assertEqual(event["http_status"], 200)

    def test_developer_analytics_records_rejected_inspection(self):
        response = self.client.post(
            "/agent/inspect",
            json=self.unknown_transaction,
            headers=self.agent_headers
        )

        self.assertEqual(response.status_code, 200)

        analytics_response = self.client.get("/developer/analytics")
        self.assertEqual(analytics_response.status_code, 200)

        summary = analytics_response.json()["analytics"]["summary"]

        self.assertEqual(summary["total_inspections"], 1)
        self.assertEqual(summary["approval_required"], 1)

    def test_developer_analytics_records_rate_limit(self):
        from app.auth import hash_token
        import app.final_security as final_security

        key_record = self.tracker.get_developer_api_key(
            hash_token(self.agent_api_key)
        )
        limiter_key = ("gateway_api_key", key_record["id"])
        original_limit = final_security._GATEWAY_KEY_MAX_REQUESTS

        try:
            final_security._GATEWAY_ATTEMPTS[limiter_key].clear()
            final_security._GATEWAY_KEY_MAX_REQUESTS = 1

            first = self.client.post(
                "/agent/inspect",
                json=self.safe_transaction,
                headers=self.agent_headers
            )

            second = self.client.post(
                "/agent/inspect",
                json={
                    **self.safe_transaction,
                    "transaction_id": "api-rate-limit-002"
                },
                headers=self.agent_headers
            )

            self.assertEqual(first.status_code, 200)
            self.assertEqual(second.status_code, 429)

            analytics_response = self.client.get("/developer/analytics")
            self.assertEqual(analytics_response.status_code, 200)

            summary = analytics_response.json()["analytics"]["summary"]

            self.assertEqual(summary["total_inspections"], 1)
            self.assertEqual(summary["rate_limit_events"], 1)

            event = analytics_response.json()["analytics"]["recent_events"][0]
            self.assertEqual(event["event_type"], "RATE_LIMIT")
            self.assertEqual(event["http_status"], 429)

        finally:
            final_security._GATEWAY_KEY_MAX_REQUESTS = original_limit
            final_security._GATEWAY_ATTEMPTS[limiter_key].clear()

    def test_developer_analytics_requires_login(self):
        client = TestClient(api.app)

        try:
            response = client.get("/developer/analytics")
            self.assertEqual(response.status_code, 401)
        finally:
            client.close()


    # DEVELOPER API KEY TESTS

    def test_developer_api_key_creation(self):
        response = self.client.post(
            "/developer/api-keys",
            json={"name": "My SDK"},
            headers=self.csrf_headers
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["api_key"].startswith("ag_live_"))
        self.assertEqual(data["name"], "My SDK")
        self.assertIsNotNone(
            self.tracker.get_developer_api_key(
                __import__("app.auth", fromlist=["hash_token"]).hash_token(data["api_key"])
            )
        )

    def test_developer_api_key_creation_requires_login(self):
        client = TestClient(api.app)
        try:
            response = client.post(
                "/developer/api-keys",
                json={"name": "Unauthenticated"}
            )
            self.assertEqual(response.status_code, 401)
        finally:
            client.close()

    def test_developer_api_key_creation_requires_csrf(self):
        response = self.client.post(
            "/developer/api-keys",
            json={"name": "No CSRF"}
        )
        self.assertEqual(response.status_code, 403)

    def test_developer_api_key_listing_hides_hash(self):
        self.client.post(
            "/developer/api-keys",
            json={"name": "List Test"},
            headers=self.csrf_headers
        )
        response = self.client.get("/developer/api-keys")
        self.assertEqual(response.status_code, 200)
        record = response.json()["api_keys"][0]
        self.assertEqual(record["name"], "List Test")
        self.assertNotIn("key_hash", record)

    def test_developer_api_key_revocation(self):
        created = self.client.post(
            "/developer/api-keys",
            json={"name": "Revoke Test"},
            headers=self.csrf_headers
        )
        key_id = created.json()["id"]

        response = self.client.delete(
            f"/developer/api-keys/{key_id}",
            headers=self.csrf_headers
        )
        self.assertEqual(response.status_code, 200)

    def test_developer_api_key_revocation_requires_csrf(self):
        created = self.client.post(
            "/developer/api-keys",
            json={"name": "CSRF Revoke"},
            headers=self.csrf_headers
        )
        key_id = created.json()["id"]

        response = self.client.delete(
            f"/developer/api-keys/{key_id}"
        )
        self.assertEqual(response.status_code, 403)


    # NEAR WALLET BEHAVIOUR API TESTS

    def make_wallet_behavior_analysis(self, network="mainnet", account="alice.near"):
        return {
            "analysis_type": "deterministic_near_transaction_analysis",
            "network": network,
            "transaction_hash": "E" * 44,
            "finality": "FINAL",
            "investigation_complete": True,
            "involved_accounts": [account, "market.near"],
            "findings": [],
            "receipt_summary": {
                "total": 0,
                "successful": 0,
                "failed": 0,
                "unknown": 0,
                "unresolved": 0
            },
            "contract_interactions": []
        }

    @patch("app.api.analyze_near_transaction")
    @patch("app.api.NearRPCClient")
    def test_wallet_behavior_success(self, mock_client, mock_analyzer):
        mock_client.return_value.validate_account_id.side_effect = (
            lambda value: value
        )
        mock_client.return_value.validate_transaction_hash.side_effect = (
            lambda value: value
        )
        mock_client.return_value.get_transaction.return_value = {
            "network": "mainnet",
            "transaction_hash": "E" * 44
        }
        mock_analyzer.return_value = self.make_wallet_behavior_analysis()

        response = self.client.post(
            "/near/accounts/alice.near/behavior",
            headers=self.csrf_headers,
            json={
                "transactions": [{
                    "transaction_hash": "E" * 44,
                    "sender_account_id": "alice.near"
                }]
            }
        )

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["account_id"], "alice.near")
        self.assertEqual(data["transaction_count"], 1)
        self.assertEqual(data["network"], "mainnet")
        self.assertTrue(data["inspection_only"])
        self.assertFalse(data["execution_performed"])
        self.assertFalse(data["transaction_signed"])
        self.assertFalse(data["transaction_broadcast"])

        mock_client.assert_called_once_with(network="mainnet")
        mock_client.return_value.get_transaction.assert_called_once_with(
            "E" * 44,
            "alice.near"
        )

    @patch("app.api.analyze_near_transaction")
    @patch("app.api.NearRPCClient")
    def test_wallet_behavior_testnet_selection(self, mock_client, mock_analyzer):
        mock_client.return_value.validate_account_id.side_effect = (
            lambda value: value
        )
        mock_client.return_value.validate_transaction_hash.side_effect = (
            lambda value: value
        )
        mock_client.return_value.get_transaction.return_value = {
            "network": "testnet",
            "transaction_hash": "E" * 44
        }
        mock_analyzer.return_value = self.make_wallet_behavior_analysis(
            network="testnet"
        )

        response = self.client.post(
            "/near/accounts/alice.near/behavior?network=testnet",
            headers=self.csrf_headers,
            json={
                "transactions": [{
                    "transaction_hash": "E" * 44,
                    "sender_account_id": "alice.near"
                }]
            }
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["network"], "testnet")
        mock_client.assert_called_once_with(network="testnet")

    @patch("app.api.NearRPCClient")
    def test_wallet_behavior_rejects_invalid_sample_count(self, mock_client):
        response = self.client.post(
            "/near/accounts/alice.near/behavior",
            headers=self.csrf_headers,
            json={"transactions": []}
        )

        self.assertEqual(response.status_code, 400)
        mock_client.assert_not_called()

    @patch("app.api.analyze_near_transaction")
    @patch("app.api.NearRPCClient")
    def test_wallet_behavior_rejects_unrelated_wallet(
        self, mock_client, mock_analyzer
    ):
        mock_client.return_value.validate_account_id.side_effect = (
            lambda value: value
        )
        mock_client.return_value.validate_transaction_hash.side_effect = (
            lambda value: value
        )
        mock_client.return_value.get_transaction.return_value = {
            "network": "mainnet",
            "transaction_hash": "E" * 44
        }
        mock_analyzer.return_value = self.make_wallet_behavior_analysis(
            account="bob.near"
        )

        response = self.client.post(
            "/near/accounts/alice.near/behavior",
            headers=self.csrf_headers,
            json={
                "transactions": [{
                    "transaction_hash": "E" * 44,
                    "sender_account_id": "bob.near"
                }]
            }
        )

        self.assertEqual(response.status_code, 400)

    @patch("app.api.NearRPCClient")
    def test_wallet_behavior_rpc_failure(self, mock_client):
        mock_client.return_value.validate_account_id.side_effect = (
            lambda value: value
        )
        mock_client.return_value.validate_transaction_hash.side_effect = (
            lambda value: value
        )
        mock_client.return_value.get_transaction.side_effect = (
            NearRPCError("Unable to connect to NEAR RPC")
        )

        response = self.client.post(
            "/near/accounts/alice.near/behavior",
            headers=self.csrf_headers,
            json={
                "transactions": [{
                    "transaction_hash": "E" * 44,
                    "sender_account_id": "alice.near"
                }]
            }
        )

        self.assertEqual(response.status_code, 502)


    # ADDITIONAL WALLET BEHAVIOUR INPUT VALIDATION TESTS

    def test_wallet_behavior_rejects_invalid_wallet_id(self):
        with patch("app.api.NearRPCClient") as mock_client:
            mock_client.return_value.validate_account_id.side_effect = (
                ValueError("Invalid NEAR account ID")
            )

            response = self.client.post(
                "/near/accounts/invalid/behavior",
                headers=self.csrf_headers,
                json={
                    "transactions": [{
                        "transaction_hash": "E" * 44,
                        "sender_account_id": "alice.near"
                    }]
                }
            )

            self.assertEqual(response.status_code, 400)
            mock_client.return_value.get_transaction.assert_not_called()

    def test_wallet_behavior_rejects_invalid_transaction_hash(self):
        with patch("app.api.NearRPCClient") as mock_client:
            mock_client.return_value.validate_account_id.side_effect = (
                lambda value: value
            )
            mock_client.return_value.validate_transaction_hash.side_effect = (
                ValueError("Invalid NEAR transaction hash")
            )

            response = self.client.post(
                "/near/accounts/alice.near/behavior",
                headers=self.csrf_headers,
                json={
                    "transactions": [{
                        "transaction_hash": "invalid",
                        "sender_account_id": "alice.near"
                    }]
                }
            )

            self.assertEqual(response.status_code, 400)
            mock_client.return_value.get_transaction.assert_not_called()

    def test_wallet_behavior_rejects_duplicate_hashes_before_rpc(self):
        with patch("app.api.NearRPCClient") as mock_client:
            mock_client.return_value.validate_account_id.side_effect = (
                lambda value: value
            )
            mock_client.return_value.validate_transaction_hash.side_effect = (
                lambda value: value
            )

            response = self.client.post(
                "/near/accounts/alice.near/behavior",
                headers=self.csrf_headers,
                json={
                    "transactions": [
                        {
                            "transaction_hash": "E" * 44,
                            "sender_account_id": "alice.near"
                        },
                        {
                            "transaction_hash": "E" * 44,
                            "sender_account_id": "alice.near"
                        }
                    ]
                }
            )

            self.assertEqual(response.status_code, 400)
            mock_client.return_value.get_transaction.assert_called_once()

    # ==========================================
    # SPRINT 5 - WALLET BEHAVIOUR HISTORY API
    # ==========================================

    def _save_history_report(
        self, account="alice.near", network="mainnet",
        score=25, level="MEDIUM", count=3, created_at=1000
    ):
        report = {
            "analysis_type": "deterministic_wallet_behavior_analysis",
            "account_id": account,
            "network": network,
            "transaction_count": count,
            "behavioural_assessment": {
                "risk_score": score,
                "risk_level": level
            }
        }
        return self.tracker.save_wallet_behavior_report(
            account,
            network,
            report,
            created_at=created_at,
            owner_user_id=self.user_id
        )

    def test_wallet_behavior_history_returns_saved_reports(self):
        report_id = self._save_history_report()

        response = self.client.get(
            "/near/accounts/alice.near/behavior/history"
        )

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["success"])
        self.assertEqual(data["account_id"], "alice.near")
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["history"][0]["id"], report_id)

    def test_wallet_behavior_history_filters_network(self):
        self._save_history_report(network="mainnet")
        self._save_history_report(
            network="testnet",
        )

        response = self.client.get(
            "/near/accounts/alice.near/behavior/history",
            params={"network": "testnet"}
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 1)
        self.assertEqual(response.json()["network"], "testnet")

    def test_wallet_behavior_history_rejects_invalid_wallet(self):
        with patch("app.api.NearRPCClient") as mock_client:
            mock_client.return_value.validate_account_id.side_effect = (
                ValueError("Invalid NEAR account ID")
            )

            response = self.client.get(
                "/near/accounts/invalid/behavior/history"
            )

        self.assertEqual(response.status_code, 400)

    def test_wallet_behavior_history_report_retrieval(self):
        report_id = self._save_history_report(score=42)

        response = self.client.get(
            f"/near/behavior/report/{report_id}"
        )

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["success"])
        self.assertEqual(data["record"]["id"], report_id)
        self.assertEqual(data["record"]["report"]["account_id"], "alice.near")

    def test_wallet_behavior_history_report_not_found(self):
        response = self.client.get("/near/behavior/report/99999")

        self.assertEqual(response.status_code, 404)

    def test_wallet_behavior_reports_can_be_compared(self):
        first_id = self._save_history_report(
            score=20, level="LOW", count=3, created_at=1000
        )
        second_id = self._save_history_report(
            score=65, level="HIGH", count=5, created_at=2000
        )

        response = self.client.get(
            "/near/behavior/history/compare",
            params={
                "first_id": first_id,
                "second_id": second_id
            }
        )

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["success"])
        self.assertEqual(
            data["comparison_scope"],
            "TWO_SAVED_SAMPLE_BASED_INVESTIGATIONS"
        )
        self.assertEqual(data["changes"]["risk_score"], 45)
        self.assertEqual(data["changes"]["transaction_count"], 2)
        self.assertTrue(data["changes"]["risk_level_changed"])

    def test_wallet_behavior_comparison_rejects_different_wallets(self):
        first_id = self._save_history_report(account="alice.near")
        second_id = self._save_history_report(
            account="bob.near"
        )

        response = self.client.get(
            "/near/behavior/history/compare",
            params={
                "first_id": first_id,
                "second_id": second_id
            }
        )

        self.assertEqual(response.status_code, 400)

    def test_wallet_behavior_comparison_rejects_same_report(self):
        report_id = self._save_history_report()

        response = self.client.get(
            "/near/behavior/history/compare",
            params={
                "first_id": report_id,
                "second_id": report_id
            }
        )

        self.assertEqual(response.status_code, 400)


    # ==========================================
    # SPRINT 6 - WALLET BEHAVIOUR OWNER ISOLATION
    # ==========================================

    def test_wallet_behavior_routes_require_authenticated_user(self):
        unauthenticated = TestClient(api.app)

        try:
            responses = [
                unauthenticated.post(
                    "/near/accounts/alice.near/behavior",
                    json={"transactions": []}
                ),
                unauthenticated.get(
                    "/near/accounts/alice.near/behavior/history"
                ),
                unauthenticated.get(
                    "/near/behavior/report/1"
                ),
                unauthenticated.get(
                    "/near/behavior/history/compare",
                    params={"first_id": 1, "second_id": 2}
                )
            ]

            for response in responses:
                self.assertEqual(response.status_code, 401)

        finally:
            unauthenticated.close()

    def test_wallet_behavior_report_and_comparison_enforce_owner(self):
        own_report_id = self._save_history_report()

        import time
        from app.auth import hash_password

        password_hash, password_salt = hash_password(
            "OtherUserPassword123!"
        )

        other_id = self.tracker.create_user(
            "other-user@example.com",
            password_hash,
            password_salt,
            int(time.time())
        )
        self.tracker.verify_user_email(other_id, int(time.time()))

        other_report = {
            "analysis_type": "deterministic_wallet_behavior_analysis",
            "account_id": "alice.near",
            "network": "mainnet",
            "transaction_count": 5,
            "behavioural_assessment": {
                "risk_score": 70,
                "risk_level": "HIGH"
            }
        }

        other_report_id = self.tracker.save_wallet_behavior_report(
            "alice.near",
            "mainnet",
            other_report,
            created_at=2000,
            owner_user_id=other_id
        )

        try:
            response = self.client.get(
                f"/near/behavior/report/{other_report_id}"
            )
            self.assertEqual(response.status_code, 404)

            response = self.client.get(
                "/near/behavior/history/compare",
                params={
                    "first_id": own_report_id,
                    "second_id": other_report_id
                }
            )
            self.assertEqual(response.status_code, 404)

        finally:
            pass

    def test_wallet_behavior_history_isolated_by_owner(self):
        own_report_id = self._save_history_report()

        import time
        from app.auth import hash_password

        password_hash, password_salt = hash_password(
            "OtherUserPassword123!"
        )

        other_id = self.tracker.create_user(
            "history-owner@example.com",
            password_hash,
            password_salt,
            int(time.time())
        )
        self.tracker.verify_user_email(other_id, int(time.time()))

        other_report = {
            "analysis_type": "deterministic_wallet_behavior_analysis",
            "account_id": "alice.near",
            "network": "mainnet",
            "transaction_count": 8,
            "behavioural_assessment": {
                "risk_score": 85,
                "risk_level": "HIGH"
            }
        }

        self.tracker.save_wallet_behavior_report(
            "alice.near",
            "mainnet",
            other_report,
            created_at=2000,
            owner_user_id=other_id
        )

        response = self.client.get(
            "/near/accounts/alice.near/behavior/history"
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 1)
        self.assertEqual(
            response.json()["history"][0]["id"],
            own_report_id
        )

    def test_wallet_behavior_legacy_ownerless_report_hidden_from_api(self):
        legacy_report = {
            "analysis_type": "deterministic_wallet_behavior_analysis",
            "account_id": "alice.near",
            "network": "mainnet",
            "transaction_count": 2,
            "behavioural_assessment": {
                "risk_score": 15,
                "risk_level": "LOW"
            }
        }

        legacy_report_id = self.tracker.save_wallet_behavior_report(
            "alice.near",
            "mainnet",
            legacy_report,
            created_at=500
        )

        response = self.client.get(
            f"/near/behavior/report/{legacy_report_id}"
        )
        self.assertEqual(response.status_code, 404)

        response = self.client.get(
            "/near/accounts/alice.near/behavior/history"
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 0)

if __name__ == "__main__":
    unittest.main()
