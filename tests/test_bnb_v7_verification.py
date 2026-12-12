import unittest
from unittest.mock import patch

from fastapi import HTTPException

import app.bnb_v7 as v7


class TestBNBV7Verification(unittest.TestCase):

    WALLET = "0x5c29ef39a552ad27a841925302072503386539e8"
    OTHER_WALLET = "0x1234567890abcdef1234567890abcdef12345678"
    FACTORY = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    VAULT = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    ZERO = "0x0000000000000000000000000000000000000000"

    def setUp(self):
        self.state = {
            "owner": self.WALLET,
            "has_vault": True,
            "paused": False,
            "max_transaction": 10**17,
            "daily_limit": 5 * 10**17,
            "daily_spent": 0,
            "pending_recipient": self.ZERO,
            "recovery_ready": 0
        }

        self.patches = [
            patch.object(v7, "check_network", return_value=97),
            patch.object(v7, "validate_address", side_effect=lambda x: x),
            patch.object(
                v7, "load_deployment",
                return_value={"factoryAddress": self.FACTORY}
            ),
            patch.object(v7, "contract_exists", return_value=True),
            patch.object(
                v7, "function_call",
                side_effect=self.fake_function_call
            )
        ]

        for item in self.patches:
            item.start()

        self.addCleanup(self.stop_patches)

    def stop_patches(self):
        for item in reversed(self.patches):
            item.stop()

    def fake_function_call(
        self, address, signature, input_types=None,
        input_values=None, output_types=None
    ):
        responses = {
            "hasVault(address)": [self.state["has_vault"]],
            "getVault(address)": [self.VAULT],
            "owner()": [self.state["owner"]],
            "paused()": [self.state["paused"]],
            "maxTransactionValue()": [self.state["max_transaction"]],
            "dailySpendingLimit()": [self.state["daily_limit"]],
            "getCurrentDaySpending()": [self.state["daily_spent"]],
            "pendingRecoveryRecipient()": [
                self.state["pending_recipient"]
            ],
            "recoveryReadyAt()": [self.state["recovery_ready"]]
        }
        return responses[signature]

    def verify(self):
        return v7.v7_verification(wallet=self.WALLET)

    def test_valid_deployment_is_verified(self):
        result = self.verify()

        self.assertEqual(result["verification_status"], "VERIFIED")
        self.assertTrue(result["operationally_ready"])
        self.assertTrue(all(result["checks"].values()))
        self.assertTrue(result["read_only"])
        self.assertTrue(result["verified_at"])

    def test_unregistered_wallet_is_partial(self):
        self.state["has_vault"] = False

        result = self.verify()

        self.assertEqual(result["verification_status"], "PARTIAL")
        self.assertFalse(result["operationally_ready"])
        self.assertIsNone(result["vault_address"])

    def test_owner_mismatch_fails_verification(self):
        self.state["owner"] = self.OTHER_WALLET

        result = self.verify()

        self.assertEqual(result["verification_status"], "FAILED")
        self.assertFalse(result["checks"]["vault_owner_matches_wallet"])
        self.assertFalse(result["operationally_ready"])

    def test_paused_vault_remains_verified_but_not_ready(self):
        self.state["paused"] = True

        result = self.verify()

        self.assertEqual(result["verification_status"], "VERIFIED")
        self.assertFalse(result["operationally_ready"])
        self.assertTrue(result["security_state"]["paused"])

    def test_pending_recovery_remains_verified_but_not_ready(self):
        self.state["pending_recipient"] = self.OTHER_WALLET

        result = self.verify()

        self.assertEqual(result["verification_status"], "VERIFIED")
        self.assertFalse(result["operationally_ready"])
        self.assertTrue(result["security_state"]["recovery_pending"])

    def test_missing_transaction_limit_fails_verification(self):
        self.state["max_transaction"] = 0

        result = self.verify()

        self.assertEqual(result["verification_status"], "FAILED")
        self.assertFalse(result["checks"]["transaction_limit_configured"])

    def test_missing_daily_limit_fails_verification(self):
        self.state["daily_limit"] = 0

        result = self.verify()

        self.assertEqual(result["verification_status"], "FAILED")
        self.assertFalse(result["checks"]["daily_limit_configured"])


if __name__ == "__main__":
    unittest.main()
