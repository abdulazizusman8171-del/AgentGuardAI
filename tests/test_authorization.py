import tempfile
import unittest
from pathlib import Path

from app.authorization import WalletAuthorization, AuthorizationError
from app.storage import SQLiteTransactionTracker


class TestWalletAuthorizationIntent(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db = Path(self.temp_dir.name) / "aae.db"
        self.storage = SQLiteTransactionTracker(self.db)
        self.user_id = self.storage.create_user(
            email="aae-user@example.test", password_hash="hash",
            password_salt="salt", created_at=100
        )
        self.session_id = self.storage.create_user_session(
            self.user_id, "test-session-token-hash", 0, 4102444800
        )
        self.engine = WalletAuthorization(self.storage, lifetime=300)
        self.transaction = {
            "transaction_id": "aae-001", "network": "bnb", "asset": "NATIVE",
            "amount": "0.05", "wallet_address": "0x" + "1" * 40,
            "recipient_address": "0x" + "2" * 40, "calldata": "0x",
        }

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_issues_typed_data_bound_to_expected_fields(self):
        result = self.engine.issue(self.transaction, self.transaction["wallet_address"], self.user_id, session_id=self.session_id, now=100)
        typed = result["authorization"]
        self.assertEqual(typed["domain"]["chainId"], 97)
        self.assertEqual(typed["message"]["amountWei"], 50_000_000_000_000_000)
        self.assertEqual(typed["message"]["wallet"], self.transaction["wallet_address"])
        self.assertEqual(typed["message"]["recipient"], self.transaction["recipient_address"])
        self.assertEqual(result["expires_at"], 400)
        self.assertEqual(len(result["nonce"]), 66)

    def test_nonce_cannot_be_consumed_from_another_session(self):
        issued = self.engine.issue(
            self.transaction, self.transaction["wallet_address"],
            self.user_id, session_id=self.session_id, now=100
        )
        other_session_id = self.storage.create_user_session(
            self.user_id, "second-session-token-hash", 101, 4102444800
        )
        intent = self.engine._canonical_intent(
            self.transaction, self.transaction["wallet_address"], 97
        )
        consumed = self.storage.consume_wallet_authorization_nonce(
            nonce_hash=__import__("hashlib").sha256(issued["nonce"].encode()).hexdigest(),
            user_id=self.user_id,
            wallet_address=self.transaction["wallet_address"],
            chain_id=97,
            intent_hash=self.engine._intent_hash(intent),
            expires_at=issued["expires_at"],
            now=102,
            session_id=other_session_id,
        )
        self.assertFalse(consumed)

    def test_logout_revokes_session_and_invalidates_its_nonce(self):
        issued = self.engine.issue(
            self.transaction, self.transaction["wallet_address"],
            self.user_id, session_id=self.session_id, now=100
        )
        self.assertTrue(
            self.storage.revoke_user_session("test-session-token-hash", 101)
        )
        intent = self.engine._canonical_intent(
            self.transaction, self.transaction["wallet_address"], 97
        )
        consumed = self.storage.consume_wallet_authorization_nonce(
            nonce_hash=__import__("hashlib").sha256(issued["nonce"].encode()).hexdigest(),
            user_id=self.user_id,
            wallet_address=self.transaction["wallet_address"],
            chain_id=97,
            intent_hash=self.engine._intent_hash(intent),
            expires_at=issued["expires_at"],
            now=102,
            session_id=self.session_id,
        )
        self.assertFalse(consumed)

    def test_expired_session_cannot_consume_nonce(self):
        issued = self.engine.issue(
            self.transaction, self.transaction["wallet_address"],
            self.user_id, session_id=self.session_id, now=100
        )
        intent = self.engine._canonical_intent(
            self.transaction, self.transaction["wallet_address"], 97
        )
        consumed = self.storage.consume_wallet_authorization_and_approval(
            nonce_hash=__import__("hashlib").sha256(issued["nonce"].encode()).hexdigest(),
            user_id=self.user_id,
            session_id=self.session_id,
            wallet_address=self.transaction["wallet_address"],
            chain_id=97,
            intent_hash=self.engine._intent_hash(intent),
            expires_at=issued["expires_at"],
            now=4102444800,
        )
        self.assertFalse(consumed["consumed"])

    def test_rejects_other_chain_and_token_asset(self):
        with self.assertRaises(AuthorizationError):
            self.engine.issue(self.transaction, self.transaction["wallet_address"], self.user_id, session_id=self.session_id, chain_id=56)
        token_tx = dict(self.transaction, asset="USDT")
        with self.assertRaises(AuthorizationError):
            self.engine.issue(token_tx, self.transaction["wallet_address"], self.user_id, session_id=self.session_id)

    def test_rejects_invalid_wallet_or_recipient(self):
        with self.assertRaises(AuthorizationError):
            self.engine.issue(self.transaction, "not-an-address", self.user_id, session_id=self.session_id)
        invalid = dict(self.transaction, recipient_address="0x123")
        with self.assertRaises(AuthorizationError):
            self.engine.issue(invalid, self.transaction["wallet_address"], self.user_id, session_id=self.session_id)
    def test_rejects_amount_with_more_than_18_decimal_places(self):
        invalid = dict(self.transaction, amount="0.0000000000000000001")
        with self.assertRaisesRegex(AuthorizationError, "more precision than wei"):
            self.engine.issue(invalid, self.transaction["wallet_address"], self.user_id, session_id=self.session_id)

    def test_rejects_non_finite_amount(self):
        for amount in ("NaN", "Infinity", "-Infinity"):
            invalid = dict(self.transaction, amount=amount)
            with self.assertRaises(AuthorizationError):
                self.engine.issue(invalid, self.transaction["wallet_address"], self.user_id, session_id=self.session_id)

    def test_rejects_unlimited_token_approval_in_native_bnb_aae_v1(self):
        invalid = dict(self.transaction, unlimited_approval=True)
        with self.assertRaisesRegex(AuthorizationError, "token approval authorization is not supported"):
            self.engine.issue(invalid, self.transaction["wallet_address"], self.user_id, session_id=self.session_id)
