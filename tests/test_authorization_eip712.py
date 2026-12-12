"""Real EIP-712 signature round-trip tests (requires eth-account)."""
import tempfile
import unittest
from pathlib import Path

try:
    from eth_account import Account
    from eth_account.messages import encode_typed_data
except ImportError:  # Keep the rest of the suite runnable without optional env setup.
    Account = None
    encode_typed_data = None

from app.authorization import WalletAuthorization, AuthorizationError
from app.storage import SQLiteTransactionTracker


@unittest.skipIf(Account is None, "eth-account is required for real EIP-712 tests")
class TestRealEIP712Authorization(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage = SQLiteTransactionTracker(Path(self.temp_dir.name) / "real-eip712.db")
        self.user_id = self.storage.create_user(
            email="real-eip712@example.test", password_hash="hash",
            password_salt="salt", created_at=100,
        )
        self.session_id = self.storage.create_user_session(
            self.user_id, "eip712-test-session", 100, 1000
        )
        self.engine = WalletAuthorization(self.storage, lifetime=300)
        self.account = Account.create()
        self.transaction = {
            "transaction_id": "real-eip712-001", "network": "bnb", "asset": "NATIVE",
            "amount": "0.05", "wallet_address": self.account.address,
            "recipient_address": "0x" + "2" * 40, "calldata": "0x",
        }

    def tearDown(self):
        self.temp_dir.cleanup()

    def _issue_and_sign(self):
        issued = self.engine.issue(self.transaction, self.account.address, self.user_id, self.session_id, now=100)
        signable = encode_typed_data(full_message=issued["authorization"])
        signed = Account.sign_message(signable, private_key=self.account.key)
        return issued, signed.signature.hex()

    def test_real_signature_authorizes_exact_intent_once(self):
        issued, signature = self._issue_and_sign()
        result = self.engine.verify_and_consume(
            self.transaction, self.account.address, self.user_id, self.session_id,
            issued["nonce"], issued["expires_at"], signature,
            chain_id=97, now=101,
        )
        self.assertTrue(result["authorized"])
        with self.assertRaises(AuthorizationError):
            self.engine.verify_and_consume(
                self.transaction, self.account.address, self.user_id, self.session_id,
                issued["nonce"], issued["expires_at"], signature,
                chain_id=97, now=101,
            )

    def test_real_signature_does_not_authorize_tampered_recipient(self):
        issued, signature = self._issue_and_sign()
        tampered = dict(self.transaction, recipient_address="0x" + "3" * 40)
        with self.assertRaises(AuthorizationError):
            self.engine.verify_and_consume(
                tampered, self.account.address, self.user_id, self.session_id,
                issued["nonce"], issued["expires_at"], signature,
                chain_id=97, now=101,
            )

    def test_signature_from_different_wallet_is_rejected(self):
        issued = self.engine.issue(self.transaction, self.account.address, self.user_id, self.session_id, now=100)
        other = Account.create()
        signable = encode_typed_data(full_message=issued["authorization"])
        signed = Account.sign_message(signable, private_key=other.key)
        with self.assertRaisesRegex(AuthorizationError, "does not match"):
            self.engine.verify_and_consume(
                self.transaction, self.account.address, self.user_id, self.session_id,
                issued["nonce"], issued["expires_at"], signed.signature.hex(),
                chain_id=97, now=101,
            )


if __name__ == "__main__":
    unittest.main()
