"""Regression tests for atomic AAE nonce and approval consumption."""
import hashlib
import json
import tempfile
import threading
from contextlib import closing
import unittest
from pathlib import Path

from app.storage import SQLiteTransactionTracker


class TestAtomicWalletAuthorization(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage = SQLiteTransactionTracker(Path(self.temp_dir.name) / "atomic.db")
        self.user_id = self.storage.create_user(
            email="atomic@example.test",
            password_hash="hash",
            password_salt="salt",
            created_at=100,
        )
        self.session_id = self.storage.create_user_session(
            self.user_id, "atomic-test-session", 100, 1000
        )
        self.wallet = "0x" + "1" * 40
        self.intent_hash = "intent-hash"
        self.nonce = "nonce-hash"
        self.expires_at = 500
        self.now = 200
        self.transaction = {
            "transaction_id": "atomic-tx-1",
            "network": "bnb",
            "amount": "0.05",
            "recipient_address": "0x" + "2" * 40,
        }
        self.transaction_json = json.dumps(
            self.transaction, sort_keys=True, separators=(",", ":")
        )
        self.fingerprint = hashlib.sha256(
            self.transaction_json.encode("utf-8")
        ).hexdigest()
        self._create_nonce()

    def tearDown(self):
        self.temp_dir.cleanup()

    def _create_nonce(self):
        self.storage.create_wallet_authorization_nonce(
            nonce_hash=self.nonce,
            user_id=self.user_id,
            session_id=self.session_id,
            wallet_address=self.wallet,
            chain_id=97,
            intent_hash=self.intent_hash,
            created_at=100,
            expires_at=self.expires_at,
        )

    def _create_approved_record(self, approval_id="approval-1"):
        self.storage.create_pending_approval(
            approval_id=approval_id,
            transaction_id=self.transaction["transaction_id"],
            transaction_json=self.transaction_json,
            fingerprint=self.fingerprint,
            created_at=100,
            expires_at=500,
            owner_user_id=self.user_id,
        )
        self.assertTrue(
            self.storage.approve_pending_approval(
                approval_id, self.now, owner_user_id=self.user_id
            )
        )
        return approval_id

    def _consume(self, approval_id=None, tx_json=None, fingerprint=None):
        return self.storage.consume_wallet_authorization_and_approval(
            nonce_hash=self.nonce,
            user_id=self.user_id,
            session_id=self.session_id,
            wallet_address=self.wallet,
            chain_id=97,
            intent_hash=self.intent_hash,
            expires_at=self.expires_at,
            now=self.now,
            approval_id=approval_id,
            approval_transaction_json=tx_json,
            approval_fingerprint=fingerprint,
        )

    def _nonce_used(self):
        with closing(self.storage._connect()) as connection:
            row = connection.execute(
                "SELECT used_at FROM wallet_authorization_nonces WHERE nonce_hash=?",
                (self.nonce,),
            ).fetchone()
        return row[0] is not None

    def _approval_status(self, approval_id):
        with closing(self.storage._connect()) as connection:
            row = connection.execute(
                "SELECT status FROM pending_approvals WHERE approval_id=?",
                (approval_id,),
            ).fetchone()
        return row[0] if row else None

    def test_missing_approval_does_not_consume_nonce(self):
        result = self._consume(approval_id="missing")
        self.assertFalse(result["consumed"])
        self.assertFalse(self._nonce_used())

    def test_transaction_mismatch_does_not_consume_either_record(self):
        approval_id = self._create_approved_record()
        altered_json = self.transaction_json.replace("0.05", "0.06")
        result = self._consume(approval_id, altered_json, self.fingerprint)
        self.assertFalse(result["consumed"])
        self.assertFalse(self._nonce_used())
        self.assertEqual(self._approval_status(approval_id), "APPROVED")

    def test_valid_approval_and_nonce_are_consumed_together(self):
        approval_id = self._create_approved_record()
        result = self._consume(approval_id, self.transaction_json, self.fingerprint)
        self.assertTrue(result["consumed"])
        self.assertTrue(self._nonce_used())
        self.assertEqual(self._approval_status(approval_id), "CONSUMED")

    def test_nonce_only_consumption_is_one_time(self):
        first = self._consume()
        second = self._consume()
        self.assertTrue(first["consumed"])
        self.assertFalse(second["consumed"])

    def test_concurrent_requests_only_consume_once(self):
        outcomes = []
        barrier = threading.Barrier(2)

        def worker():
            barrier.wait()
            outcomes.append(self._consume()["consumed"])

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(sorted(outcomes), [False, True])
        self.assertTrue(self._nonce_used())


if __name__ == "__main__":
    unittest.main()
