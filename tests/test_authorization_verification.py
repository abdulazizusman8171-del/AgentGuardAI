"""Control-flow tests for AAE signature verification (crypto backend mocked).

These tests exercise signer matching, intent binding and nonce consumption.
They do not replace integration tests with real eth-account signatures.
"""
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from app.authorization import WalletAuthorization, AuthorizationError
from app.storage import SQLiteTransactionTracker


class TestWalletAuthorizationVerification(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage = SQLiteTransactionTracker(Path(self.temp_dir.name) / "verify.db")
        self.user_id = self.storage.create_user(
            email="verify@example.test", password_hash="hash",
            password_salt="salt", created_at=100,
        )
        self.session_id = self.storage.create_user_session(
            self.user_id, "verify-test-session", 100, 1000
        )
        self.engine = WalletAuthorization(self.storage, lifetime=300)
        self.wallet = "0x" + "1" * 40
        self.transaction = {
            "transaction_id": "verify-001", "network": "bnb", "asset": "NATIVE",
            "amount": "0.05", "wallet_address": self.wallet,
            "recipient_address": "0x" + "2" * 40, "calldata": "0x",
        }
        self.signature = "0x" + "a" * 130
        self.recovered_wallet = self.wallet
        self.encode_calls = []

        account_module = types.ModuleType("eth_account")
        class Account:
            @staticmethod
            def recover_message(signable, signature):
                return self.recovered_wallet
        account_module.Account = Account

        messages_module = types.ModuleType("eth_account.messages")
        def encode_typed_data(full_message):
            self.encode_calls.append(full_message)
            return "mock-signable-message"
        messages_module.encode_typed_data = encode_typed_data
        self.modules = {"eth_account": account_module, "eth_account.messages": messages_module}

    def tearDown(self):
        self.temp_dir.cleanup()

    def _issue(self):
        return self.engine.issue(self.transaction, self.wallet, self.user_id, self.session_id, now=100)

    def _verify(self, issued, transaction=None):
        return self.engine.verify_and_consume(
            transaction=transaction or self.transaction,
            wallet_address=self.wallet,
            user_id=self.user_id,
            session_id=self.session_id,
            nonce=issued["nonce"], expires_at=issued["expires_at"],
            signature=self.signature, chain_id=97, now=101,
        )

    def test_valid_recovered_wallet_consumes_nonce_once(self):
        issued = self._issue()
        with patch.dict(sys.modules, self.modules):
            result = self._verify(issued)
            self.assertTrue(result["authorized"])
            self.assertTrue(result["nonce_consumed"])
            with self.assertRaisesRegex(AuthorizationError, "already used"):
                self._verify(issued)

    def test_wrong_recovered_wallet_is_rejected_without_consuming_nonce(self):
        issued = self._issue()
        self.recovered_wallet = "0x" + "3" * 40
        with patch.dict(sys.modules, self.modules):
            with self.assertRaisesRegex(AuthorizationError, "does not match"):
                self._verify(issued)
        self.recovered_wallet = self.wallet
        with patch.dict(sys.modules, self.modules):
            self.assertTrue(self._verify(issued)["authorized"])

    def test_modified_transaction_cannot_consume_issued_nonce(self):
        issued = self._issue()
        modified = dict(self.transaction, amount="0.06")
        with patch.dict(sys.modules, self.modules):
            with self.assertRaisesRegex(AuthorizationError, "mismatched"):
                self._verify(issued, modified)

    def test_expired_typed_intent_is_rejected(self):
        issued = self._issue()
        with patch.dict(sys.modules, self.modules):
            with self.assertRaisesRegex(AuthorizationError, "expired"):
                self.engine.verify_and_consume(
                    self.transaction, self.wallet, self.user_id, self.session_id, issued["nonce"],
                    issued["expires_at"], self.signature, chain_id=97, now=400,
                )


if __name__ == "__main__":
    unittest.main()
