import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from app.api import app


class TestAaeIntelligenceWalletPreflight(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    @patch("app.bnb_v7.bnb_v7_preflight", return_value={"passed": True, "reasons": [], "checks": {}})
    def test_intelligence_passes_wallet_to_v7_preflight_once(self, preflight):
        response = self.client.post("/intelligence", json={
            "transaction_id": "aae-ui-preflight-test",
            "amount": 0.05,
            "network": "bnb",
            "wallet_address": "0x5c29ef39a552ad27a841925302072503386539e8",
            "recipient_address": "0x1234567890abcdef1234567890abcdef12345678",
            "recipient_known": True,
            "new_contract": False,
            "unlimited_approval": False,
            "asset": "BNB",
            "calldata": "0x"
        })
        self.assertEqual(response.status_code, 200, response.text)
        preflight.assert_called_once_with(0.05, wallet_address="0x5c29ef39a552ad27a841925302072503386539e8")
        self.assertTrue(response.json()["bnb_v7_preflight"]["passed"])


if __name__ == "__main__":
    unittest.main()
