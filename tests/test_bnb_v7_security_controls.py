import unittest
from unittest.mock import patch

from fastapi import HTTPException
import app.bnb_v7 as v7


class TestBNBV7SecurityControls(unittest.TestCase):

    WALLET = "0x5c29ef39a552ad27a841925302072503386539e8"
    OTHER_WALLET = "0x1111111111111111111111111111111111111111"
    FACTORY = "0x2222222222222222222222222222222222222222"
    VAULT = "0x3333333333333333333333333333333333333333"
    ZERO = "0x0000000000000000000000000000000000000000"

    def setUp(self):
        self.state = {
            "owner": self.WALLET,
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
            patch.object(v7, "load_deployment",
                         return_value={"factoryAddress": self.FACTORY}),
            patch.object(v7, "contract_exists", return_value=True),
            patch.object(v7, "function_call",
                         side_effect=self.fake_function_call)
        ]

        for item in self.patches:
            item.start()

        self.addCleanup(self.stop_patches)

    def stop_patches(self):
        for item in reversed(self.patches):
            item.stop()

    def fake_function_call(
        self, address, signature, input_types=None,
        args=None, output_types=None
    ):
        responses = {
            "hasVault(address)": [True],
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

    def run_preflight(self, amount=0.05):
        return v7.bnb_v7_preflight(
            amount,
            wallet_address=self.WALLET
        )

    def test_zero_transaction_amount_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "positive"):
            self.run_preflight(amount=0)

    def test_valid_vault_passes_all_security_checks(self):
        result = self.run_preflight()

        self.assertTrue(result["passed"])
        self.assertTrue(all(result["checks"].values()))
        self.assertEqual(result["remaining_daily_wei"], str(5 * 10**17))

    def test_owner_mismatch_raises_http_exception(self):
        self.state["owner"] = self.OTHER_WALLET

        with self.assertRaises(HTTPException) as context:
            self.run_preflight()

        self.assertEqual(context.exception.status_code, 503)
        self.assertIn("owner does not match", context.exception.detail)

    def test_paused_vault_blocks_preflight(self):
        self.state["paused"] = True

        result = self.run_preflight()

        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["vault_not_paused"])
        self.assertIn("V7 vault is paused.", result["reasons"])

    def test_pending_recovery_blocks_preflight(self):
        self.state["pending_recipient"] = self.OTHER_WALLET

        result = self.run_preflight()

        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["no_pending_recovery"])
        self.assertTrue(result["recovery_pending"])

    def test_maximum_transaction_limit_is_enforced(self):
        result = self.run_preflight(amount=0.15)

        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["within_transaction_limit"])
        self.assertIn(
            "Transaction exceeds the V7 maximum transaction limit.",
            result["reasons"]
        )

    def test_remaining_daily_allowance_is_enforced(self):
        self.state["daily_spent"] = 45 * 10**16

        result = self.run_preflight(amount=0.1)

        self.assertFalse(result["passed"])
        self.assertEqual(result["remaining_daily_wei"], str(5 * 10**16))
        self.assertFalse(result["checks"]["within_daily_limit"])
        self.assertIn(
            "Transaction exceeds the remaining V7 daily spending allowance.",
            result["reasons"]
        )


if __name__ == "__main__":
    unittest.main()
