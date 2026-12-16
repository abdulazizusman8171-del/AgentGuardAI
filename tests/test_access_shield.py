"""Phase 3: AccessShield scanning, history, diffing and isolation."""

import os
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import access_shield, api
from app.auth import hash_password
from app.chains import ChainError
from app.chains.base import ChainAdapter, Permission
from app.storage import SQLiteTransactionTracker

PASSWORD = "AccessShieldPassword123!"
OWNER = "0x" + "a1" * 20
DRAINER = "0x" + "dd" * 20
DEX = "0x" + "de" * 20
TOKEN = "0x" + "70" * 20


class FakeChain(ChainAdapter):
    """A simulated EVM wallet whose permissions the test can change between scans."""

    network = "ethereum"

    def __init__(self):
        self.permissions = [
            Permission("ethereum", OWNER, "token_allowance", DRAINER, TOKEN, str(2 ** 256 - 1), True, "critical",
                       ["Unlimited token allowance"], {"method": "approve(spender, 0)", "calldata": "0x095ea7b3"}),
            Permission("ethereum", OWNER, "token_allowance", DEX, TOKEN, "1000", False, "low",
                       [], {"method": "approve(spender, 0)", "calldata": "0x095ea7b3"}),
        ]
        self.fail = False

    def get_native_balance(self, account):
        return "0"

    def get_permissions(self, account):
        if self.fail:
            raise ChainError("All RPC endpoints failed")
        return list(self.permissions)


class TestAccessShieldLogic(unittest.TestCase):

    def test_scan_ranks_and_plans_revocation(self):
        result = access_shield.scan(FakeChain(), OWNER.upper().replace("0X", "0x"))
        self.assertEqual(result["account"], OWNER)
        self.assertEqual([p["risk"] for p in result["permissions"]], ["critical", "low"])
        self.assertEqual(result["summary"]["by_risk"]["critical"], 1)
        self.assertEqual(result["summary"]["unlimited"], 1)
        self.assertEqual(len(result["revocation_plan"]), 1)
        self.assertEqual(result["revocation_plan"][0]["calldata"], "0x095ea7b3")

    def test_diff(self):
        chain = FakeChain()
        first = access_shield.scan(chain, OWNER)["permissions"]
        self.assertTrue(access_shield.diff(None, first)["first_scan"])
        chain.permissions = [chain.permissions[1]]
        chain.permissions[0] = Permission("ethereum", OWNER, "token_allowance", DEX, TOKEN, "5000", False, "low")
        chain.permissions.append(Permission("ethereum", OWNER, "operator_approval", DRAINER, "0x" + "90" * 20,
                                            None, True, "critical"))
        second = access_shield.scan(chain, OWNER)["permissions"]
        changes = access_shield.diff(first, second)
        self.assertEqual([p["grantee"] for p in changes["removed"]], [DRAINER])
        self.assertEqual([p["kind"] for p in changes["added"]], ["operator_approval"])
        self.assertEqual(changes["changed"][0]["fields"], ["amount"])

    def test_empty_wallet(self):
        chain = FakeChain()
        chain.permissions = []
        self.assertEqual(access_shield.scan(chain, OWNER)["summary"]["headline"], "No standing permissions found")


class TestAccessShieldApi(unittest.TestCase):

    def setUp(self):
        os.environ["AGENTGUARD_COOKIE_SECURE"] = "false"
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tracker = SQLiteTransactionTracker(Path(self.temp_dir.name) / "shield.db")
        api.tracker = self.tracker
        self.chain = FakeChain()
        self.previous_factory = api.chain_adapter_factory

        def factory(network):
            if network != "ethereum":
                raise ValueError("Unsupported blockchain network")
            return self.chain

        api.chain_adapter_factory = factory
        self.clients = []
        self.alice = self._login("alice-shield@example.com")
        self.mallory = self._login("mallory-shield@example.com")

    def tearDown(self):
        api.chain_adapter_factory = self.previous_factory
        for client in self.clients:
            client.close()
        self.temp_dir.cleanup()

    def _login(self, email):
        now = int(time.time())
        user_id = self.tracker.create_user(email, *hash_password(PASSWORD), now)
        self.tracker.verify_user_email(user_id, now)
        client = TestClient(api.app)
        self.clients.append(client)
        self.assertEqual(client.post("/auth/login", json={"email": email, "password": PASSWORD}).status_code, 200)
        return client

    def _scan(self, client, account=OWNER, network="ethereum"):
        return client.post("/access-shield/scan", json={"network": network, "account": account},
                           headers={"X-CSRF-Token": client.cookies.get("agentguard_csrf")})

    def test_scan_and_history(self):
        first = self._scan(self.alice)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertTrue(first.json()["changes"]["first_scan"])
        self.chain.permissions = self.chain.permissions[1:]
        second = self._scan(self.alice).json()
        self.assertEqual(len(second["changes"]["removed"]), 1)
        scans = self.alice.get("/access-shield/scans").json()["scans"]
        self.assertEqual(len(scans), 2)
        detail = self.alice.get(f"/access-shield/scans/{scans[0]['id']}").json()["scan"]
        self.assertEqual(len(detail["permissions"]), 1)

    def test_scans_are_private(self):
        scan_id = self._scan(self.alice).json()["scan_id"]
        self.assertEqual(self.mallory.get(f"/access-shield/scans/{scan_id}").status_code, 404)
        self.assertEqual(self.mallory.get("/access-shield/scans").json()["scans"], [])
        # Mallory scanning the same wallet starts her own history
        self.assertTrue(self._scan(self.mallory).json()["changes"]["first_scan"])

    def test_requires_login_and_csrf(self):
        anonymous = TestClient(api.app)
        self.clients.append(anonymous)
        self.assertEqual(anonymous.post("/access-shield/scan", json={"network": "ethereum", "account": OWNER}).status_code, 401)
        no_csrf = self.alice.post("/access-shield/scan", json={"network": "ethereum", "account": OWNER})
        self.assertEqual(no_csrf.status_code, 403)

    def test_bad_input_and_chain_failure(self):
        self.assertEqual(self._scan(self.alice, network="dogecoin").status_code, 400)
        self.assertEqual(self._scan(self.alice, account="0x123").status_code, 400)
        self.chain.fail = True
        response = self._scan(self.alice)
        self.assertEqual(response.status_code, 502)
        self.assertEqual(self.alice.get("/access-shield/scans").json()["scans"], [])

    def test_rate_limit(self):
        previous = api.ACCESS_SHIELD_SCANS_PER_HOUR
        api.ACCESS_SHIELD_SCANS_PER_HOUR = 2
        try:
            self.assertEqual(self._scan(self.alice).status_code, 200)
            self.assertEqual(self._scan(self.alice).status_code, 200)
            self.assertEqual(self._scan(self.alice).status_code, 429)
        finally:
            api.ACCESS_SHIELD_SCANS_PER_HOUR = previous


if __name__ == "__main__":
    unittest.main()
