import tempfile
import time
import secrets
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from eth_account import Account
from eth_account.messages import encode_typed_data

import app.api as api
from app.approval import ApprovalManager
from app.authorization import WalletAuthorization
from app.auth import hash_password
from app.storage import SQLiteTransactionTracker
from app.workflow import TransactionWorkflow


class TestAAEAPIIntegration(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        database = Path(self.temp_dir.name) / "aae_api_test.db"

        self.original_api_state = {
            "tracker": api.tracker,
            "approval_manager": api.approval_manager,
            "wallet_authorization": api.wallet_authorization,
            "workflow": api.workflow,
            "BLOCKED_RECIPIENTS": api.BLOCKED_RECIPIENTS,
        }

        self.tracker = SQLiteTransactionTracker(database)

        api.tracker = self.tracker
        api.approval_manager = ApprovalManager(
            storage=self.tracker,
            approval_lifetime=300
        )
        api.wallet_authorization = WalletAuthorization(
            storage=self.tracker,
            lifetime=300
        )
        api.BLOCKED_RECIPIENTS = []
        api.workflow = TransactionWorkflow(
            transaction_tracker=self.tracker,
            blocked_recipients=[]
        )

        import os
        os.environ["AGENTGUARD_COOKIE_SECURE"] = "false"

        self.client = TestClient(api.app)

        password_hash, password_salt = hash_password(
            "TestPassword123!"
        )

        self.user_id = self.tracker.create_user(
            "aae-api-tests@example.com",
            password_hash,
            password_salt,
            int(time.time())
        )

        self.tracker.verify_user_email(
            self.user_id,
            int(time.time())
        )

        login = self.client.post(
            "/auth/login",
            json={
                "email": "aae-api-tests@example.com",
                "password": "TestPassword123!"
            }
        )

        self.assertEqual(login.status_code, 200)

        self.csrf_headers = {
            "X-CSRF-Token": self.client.cookies.get(
                "agentguard_csrf"
            )
        }

        key_response = self.client.post(
            "/auth/approval-key",
            headers=self.csrf_headers
        )

        self.assertEqual(key_response.status_code, 200)

        self.approval_headers = {
            **self.csrf_headers,
            "X-Approval-Key": key_response.json()["approval_key"]
        }

        self.account = Account.create()

        self.transaction = {
            "transaction_id": "aae-api-test-001",
            "network": "bnb",
            "asset": "BNB",
            "amount": 0.05,
            "wallet_address": self.account.address,
            "recipient_address": "0x2222222222222222222222222222222222222222",
            "calldata": "0x",
            "recipient_known": True,
            "new_contract": False,
            "unlimited_approval": False
        }

        self.safe_report = {
            "decision": "ALLOW",
            "risk_score": 0,
            "risk_level": "LOW",
            "reasons": []
        }

        self.confirmation_report = {
            "decision": "REQUIRE_CONFIRMATION",
            "risk_score": 50,
            "risk_level": "MEDIUM",
            "reasons": ["Additional user confirmation required."]
        }

    def tearDown(self):
        self.client.close()

        api.tracker = self.original_api_state["tracker"]
        api.approval_manager = self.original_api_state["approval_manager"]
        api.wallet_authorization = self.original_api_state["wallet_authorization"]
        api.workflow = self.original_api_state["workflow"]
        api.BLOCKED_RECIPIENTS = self.original_api_state["BLOCKED_RECIPIENTS"]

        self.temp_dir.cleanup()

    def issue_and_sign(self, transaction=None):
        transaction = transaction or self.transaction

        response = self.client.post(
            "/authorization/nonce",
            headers=self.csrf_headers,
            json={
                "transaction": transaction,
                "wallet_address": self.account.address,
                "chain_id": 97
            }
        )

        self.assertEqual(response.status_code, 200)

        issued = response.json()

        signable = encode_typed_data(
            full_message=issued["authorization"]
        )

        signature = Account.sign_message(
            signable,
            private_key=self.account.key
        ).signature.hex()

        wallet_authorization = {
            "nonce": issued["nonce"],
            "expires_at": issued["expires_at"],
            "signature": signature,
            "chain_id": 97
        }

        return issued, wallet_authorization

    def process_transaction(self, wallet_authorization, transaction=None,
                            approval_id=None, headers=None):
        payload = (transaction or self.transaction).copy()
        payload["wallet_authorization"] = wallet_authorization

        if approval_id:
            payload["approval_id"] = approval_id

        return self.client.post(
            "/process",
            json=payload,
            headers=headers or self.csrf_headers
        )

    def test_nonce_issuance_returns_bnb_testnet_typed_data(self):
        response = self.client.post(
            "/authorization/nonce",
            headers=self.csrf_headers,
            json={
                "transaction": self.transaction,
                "wallet_address": self.account.address,
                "chain_id": 97
            }
        )

        self.assertEqual(response.status_code, 200)

        result = response.json()

        self.assertIn("nonce", result)
        self.assertIn("expires_at", result)
        self.assertIn("authorization", result)

        self.assertEqual(
            result["authorization"]["domain"]["chainId"],
            97
        )

        self.assertEqual(
            result["authorization"]["primaryType"],
            "TransactionIntent"
        )

    def test_network_whitespace_uses_bnb_aae_authorization(self):
        whitespace_transaction = self.transaction.copy()
        whitespace_transaction["network"] = " bnb "

        issue_response = self.client.post(
            "/authorization/nonce",
            headers=self.csrf_headers,
            json={
                "transaction": whitespace_transaction,
                "wallet_address": self.account.address,
                "chain_id": 97
            }
        )

        self.assertEqual(
            issue_response.status_code,
            200,
            issue_response.text
        )

        issued = issue_response.json()

        signable = encode_typed_data(
            full_message=issued["authorization"]
        )

        signature = Account.sign_message(
            signable,
            private_key=self.account.key
        ).signature.hex()

        wallet_auth = {
            "nonce": issued["nonce"],
            "expires_at": issued["expires_at"],
            "signature": signature,
            "chain_id": 97
        }

        with patch.object(
            api,
            "evaluate_transaction",
            return_value=self.safe_report
        ), patch(
            "app.executor.evaluate_transaction",
            return_value=self.safe_report
        ):
            first_response = self.process_transaction(
                wallet_auth,
                transaction=whitespace_transaction
            )

            self.assertEqual(
                first_response.status_code,
                200,
                first_response.text
            )

            self.assertEqual(
                first_response.json()["execution_result"]["status"],
                "EXECUTED"
            )

            replay_response = self.process_transaction(
                wallet_auth,
                transaction=whitespace_transaction
            )

        self.assertEqual(replay_response.status_code, 401)
    def test_invalid_signature_is_rejected(self):
        issued, wallet_auth = self.issue_and_sign()

        wallet_auth["signature"] = "0x" + ("00" * 65)

        with patch.object(api, "evaluate_transaction", return_value=self.safe_report), \
             patch("app.executor.evaluate_transaction", return_value=self.safe_report):
            response = self.process_transaction(wallet_auth)

        self.assertEqual(response.status_code, 401)

    def test_modified_transaction_is_rejected(self):
        issued, wallet_auth = self.issue_and_sign()

        modified = self.transaction.copy()
        modified["amount"] = 0.06

        with patch.object(api, "evaluate_transaction", return_value=self.safe_report), \
             patch("app.executor.evaluate_transaction", return_value=self.safe_report):
            response = self.process_transaction(
                wallet_auth,
                transaction=modified
            )

        self.assertEqual(response.status_code, 401)

    def test_valid_authorization_executes_simulation_once(self):
        issued, wallet_auth = self.issue_and_sign()

        with patch.object(api, "evaluate_transaction", return_value=self.safe_report), \
             patch("app.executor.evaluate_transaction", return_value=self.safe_report):
            first_response = self.process_transaction(wallet_auth)

            self.assertEqual(first_response.status_code, 200, first_response.text)
            self.assertEqual(
                first_response.json()["execution_result"]["status"],
                "EXECUTED"
            )

            replay_response = self.process_transaction(wallet_auth)

        self.assertEqual(replay_response.status_code, 401)

    def test_missing_approval_does_not_consume_wallet_nonce(self):
        issued, wallet_auth = self.issue_and_sign()

        with patch.object(api, "evaluate_transaction", return_value=self.confirmation_report), \
             patch("app.executor.evaluate_transaction", return_value=self.confirmation_report):
            missing_approval_response = self.process_transaction(
                wallet_auth,
                headers=self.approval_headers
            )

            self.assertEqual(
                missing_approval_response.status_code,
                403
            )

            create_response = self.client.post(
                "/approvals",
                json=self.transaction,
                headers=self.csrf_headers
            )

            self.assertEqual(create_response.status_code, 200)
            self.assertTrue(
                create_response.json()["approval_required"]
            )

            approval_id = create_response.json()["approval"][
                "approval_id"
            ]

            approve_response = self.client.post(
                f"/approvals/{approval_id}/approve",
                json=self.transaction,
                headers=self.approval_headers
            )

            self.assertEqual(approve_response.status_code, 200)
            self.assertTrue(approve_response.json()["approved"])

            execution_response = self.process_transaction(
                wallet_auth,
                approval_id=approval_id,
                headers=self.approval_headers
            )

        self.assertEqual(execution_response.status_code, 200, execution_response.text)
        self.assertEqual(
            execution_response.json()["execution_result"]["status"],
            "EXECUTED"
        )

        with patch.object(
            api,
            "evaluate_transaction",
            return_value=self.confirmation_report
        ), patch(
            "app.executor.evaluate_transaction",
            return_value=self.confirmation_report
        ):
            replay_response = self.process_transaction(
                wallet_auth,
                approval_id=approval_id,
                headers=self.approval_headers
            )

        self.assertEqual(replay_response.status_code, 401)



    # AAE_V14_API_SECURITY_TESTS

    def test_logout_invalidates_existing_session(self):
        response = self.client.post(
            "/auth/logout",
            headers=self.csrf_headers
        )
        self.assertEqual(response.status_code, 200)

        protected = self.client.get("/auth/me")
        self.assertEqual(protected.status_code, 401)

    def test_logout_without_csrf_is_rejected(self):
        response = self.client.post("/auth/logout")
        self.assertEqual(response.status_code, 403)

        protected = self.client.get("/auth/me")
        self.assertEqual(protected.status_code, 200)

    def test_nonce_issuance_without_csrf_is_rejected(self):
        response = self.client.post(
            "/authorization/nonce",
            json={
                "transaction": self.transaction,
                "wallet_address": self.account.address,
                "chain_id": 97
            }
        )
        self.assertEqual(response.status_code, 403)

    def test_process_without_csrf_is_rejected(self):
        issued, wallet_auth = self.issue_and_sign()

        with patch.object(
            api,
            "evaluate_transaction",
            return_value=self.safe_report
        ), patch(
            "app.executor.evaluate_transaction",
            return_value=self.safe_report
        ):
            response = self.process_transaction(
                wallet_auth,
                headers={"X-CSRF-Token": "invalid-csrf-token"}
            )

        self.assertEqual(response.status_code, 403)

    def test_nonce_cannot_be_used_from_another_login_session(self):
        issued, wallet_auth = self.issue_and_sign()

        second_client = TestClient(api.app)

        try:
            login = second_client.post(
                "/auth/login",
                json={
                    "email": "aae-api-tests@example.com",
                    "password": "TestPassword123!"
                }
            )
            self.assertEqual(login.status_code, 200)

            second_csrf = {
                "X-CSRF-Token": second_client.cookies.get(
                    "agentguard_csrf"
                )
            }

            payload = self.transaction.copy()
            payload["wallet_authorization"] = wallet_auth

            with patch.object(
                api,
                "evaluate_transaction",
                return_value=self.safe_report
            ), patch(
                "app.executor.evaluate_transaction",
                return_value=self.safe_report
            ):
                response = second_client.post(
                    "/process",
                    json=payload,
                    headers=second_csrf
                )

            self.assertEqual(response.status_code, 401)

        finally:
            second_client.close()

    def test_password_reset_revokes_existing_session(self):
        token = secrets.token_urlsafe(32)
        now = int(time.time())

        self.tracker.create_account_token(
            self.user_id,
            api.hash_token(token),
            "PASSWORD_RESET",
            now,
            now + 1800
        )

        response = self.client.post(
            "/auth/password-reset/complete",
            json={
                "token": token,
                "password": "NewTestPassword456!"
            }
        )

        self.assertEqual(response.status_code, 200)

        protected = self.client.get("/auth/me")
        self.assertEqual(protected.status_code, 401)

    def test_approval_key_recovery_revokes_existing_session(self):
        token = secrets.token_urlsafe(32)
        now = int(time.time())

        self.tracker.create_account_token(
            self.user_id,
            api.hash_token(token),
            "APPROVAL_KEY_RECOVERY",
            now,
            now + 1800
        )

        response = self.client.post(
            "/auth/approval-key/recover",
            json={"token": token}
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("approval_key", response.json())

        protected = self.client.get("/auth/me")
        self.assertEqual(protected.status_code, 401)


if __name__ == "__main__":
    unittest.main()
