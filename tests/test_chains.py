"""Phase 5: multi-chain adapters, tested against a simulated JSON-RPC node."""

import unittest

from eth_abi import encode

from app.chains import ChainError, JsonRpcTransport, get_adapter, validate_address
from app.chains.evm import (ALLOWANCE_SELECTOR, APPROVAL_FOR_ALL_TOPIC, APPROVAL_TOPIC,
                            IS_APPROVED_FOR_ALL_SELECTOR, EvmAdapter)
from app.chains.near import NearAdapter
from app.chains.solana import SolanaAdapter
from app.main import evaluate_transaction

OWNER = "0x" + "a1" * 20
TOKEN = "0x" + "70" * 20
TOKEN_REVOKED = "0x" + "71" * 20
NFT = "0x" + "90" * 20
DRAINER = "0x" + "dd" * 20
PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3"
MAX = 2 ** 256 - 1


def topic(address):
    return "0x" + "0" * 24 + address[2:]


class FakeEvmNode:
    """Answers the JSON-RPC calls EvmAdapter makes."""

    def __init__(self):
        self.allowances = {(TOKEN, DRAINER): MAX, (TOKEN, PERMIT2): 5 * 10 ** 18, (TOKEN_REVOKED, DRAINER): 0}
        self.operators = {(NFT, DRAINER): True}
        self.calls = []

    def __call__(self, url, payload, timeout):
        method, params = payload["method"], payload["params"]
        self.calls.append((url, method))
        result = None
        if method == "eth_blockNumber":
            result = hex(1_000_000)
        elif method == "eth_getBalance":
            result = hex(3 * 10 ** 18)
        elif method == "eth_getLogs":
            t0 = params[0]["topics"][0]
            if t0 == APPROVAL_TOPIC:
                result = [
                    {"address": TOKEN, "topics": [APPROVAL_TOPIC, topic(OWNER), topic(DRAINER)]},
                    {"address": TOKEN, "topics": [APPROVAL_TOPIC, topic(OWNER), topic(PERMIT2)]},
                    {"address": TOKEN_REVOKED, "topics": [APPROVAL_TOPIC, topic(OWNER), topic(DRAINER)]},
                    # ERC-721 single-token approval (4 topics) must be ignored
                    {"address": NFT, "topics": [APPROVAL_TOPIC, topic(OWNER), topic(DRAINER), "0x" + "00" * 32]},
                ] if params[0]["fromBlock"] == hex(800_000) else []
            else:
                result = [{"address": NFT, "topics": [APPROVAL_FOR_ALL_TOPIC, topic(OWNER), topic(DRAINER)]}] \
                    if params[0]["fromBlock"] == hex(800_000) else []
        elif method == "eth_call":
            to = params[0]["to"]
            data = bytes.fromhex(params[0]["data"][2:])
            spender = "0x" + data[4 + 32 + 12: 4 + 64].hex()
            if data[:4] == ALLOWANCE_SELECTOR:
                result = "0x" + encode(["uint256"], [self.allowances.get((to, spender), 0)]).hex()
            elif data[:4] == IS_APPROVED_FOR_ALL_SELECTOR:
                result = "0x" + encode(["bool"], [self.operators.get((to, spender), False)]).hex()
        return 200, {"jsonrpc": "2.0", "id": payload["id"], "result": result}


class TestAddressValidation(unittest.TestCase):

    def test_valid_addresses(self):
        self.assertEqual(validate_address("NEAR", " Bob.NEAR "), "bob.near")
        self.assertEqual(validate_address("ethereum", "0x" + "AB" * 20), "0x" + "ab" * 20)
        self.assertEqual(validate_address("solana", "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),
                         "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
        self.assertEqual(validate_address("solana", "1" * 32), "1" * 32)

    def test_invalid_addresses(self):
        for network, address in [("near", "a"), ("bnb", "0x123"), ("solana", "0OIl" * 9),
                                 ("solana", "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5D"), ("dogecoin", "x")]:
            with self.assertRaises(ValueError, msg=(network, address)):
                validate_address(network, address)

    def test_engine_accepts_solana(self):
        report = evaluate_transaction({"network": "solana", "amount": 0.1,
                                       "recipient_address": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"})
        self.assertIn(report["decision"], ("ALLOW", "REQUIRE_CONFIRMATION"))
        with self.assertRaises(ValueError):
            evaluate_transaction({"network": "solana", "amount": 0.1,
                                  "recipient_address": "not-a-key"})


class TestTransportFailover(unittest.TestCase):

    def test_fails_over_on_network_error_and_5xx(self):
        calls = []

        def post(url, payload, timeout):
            calls.append(url)
            if url.endswith("one"):
                raise ConnectionError("down")
            if url.endswith("two"):
                return 503, {}
            return 200, {"jsonrpc": "2.0", "id": 1, "result": "0x1"}

        rpc = JsonRpcTransport(["https://one", "https://two", "https://three"], post=post)
        self.assertEqual(rpc.call("eth_blockNumber", []), "0x1")
        self.assertEqual(calls, ["https://one", "https://two", "https://three"])

    def test_rpc_error_is_not_retried(self):
        calls = []

        def post(url, payload, timeout):
            calls.append(url)
            return 200, {"jsonrpc": "2.0", "id": 1, "error": {"message": "execution reverted"}}

        with self.assertRaises(ChainError):
            JsonRpcTransport(["https://a", "https://b"], post=post).call("eth_call", [])
        self.assertEqual(calls, ["https://a"])

    def test_all_endpoints_down(self):
        def post(url, payload, timeout):
            return 429, {}
        with self.assertRaises(ChainError) as ctx:
            JsonRpcTransport(["https://a", "https://b"], post=post).call("x", [])
        self.assertIn("HTTP 429", str(ctx.exception))

    def test_https_required(self):
        with self.assertRaises(ValueError):
            JsonRpcTransport(["http://insecure"])


class TestEvmAdapter(unittest.TestCase):

    def setUp(self):
        self.node = FakeEvmNode()
        transport = JsonRpcTransport(["https://rpc"], post=self.node)
        self.adapter = get_adapter("ethereum", transport=transport)
        self.adapter.lookback_blocks = 200_000

    def test_permissions_classified(self):
        perms = {(p.kind, p.grantee, p.asset): p for p in self.adapter.get_permissions(OWNER)}
        self.assertEqual(len(perms), 3)
        drain = perms[("token_allowance", DRAINER, TOKEN)]
        self.assertTrue(drain.unlimited)
        self.assertEqual(drain.risk, "critical")
        self.assertTrue(drain.revoke["calldata"].startswith("0x095ea7b3"))
        permit2 = perms[("token_allowance", PERMIT2, TOKEN)]
        self.assertEqual(permit2.risk, "low")
        self.assertEqual(permit2.details["spender_label"], "Uniswap Permit2")
        nft = perms[("operator_approval", DRAINER, NFT)]
        self.assertEqual(nft.risk, "critical")
        self.assertTrue(nft.revoke["calldata"].startswith("0xa22cb465"))

    def test_revoked_allowance_not_reported(self):
        self.assertFalse(any(p.asset == TOKEN_REVOKED for p in self.adapter.get_permissions(OWNER)))

    def test_log_queries_are_chunked(self):
        self.adapter.get_permissions(OWNER)
        self.assertEqual(sum(1 for _, m in self.node.calls if m == "eth_getLogs"), 2 * 5)

    def test_balance_and_snapshot(self):
        self.assertEqual(self.adapter.get_native_balance(OWNER), str(3 * 10 ** 18))
        snap = self.adapter.snapshot(OWNER.upper().replace("0X", "0x"))
        self.assertEqual(snap["account"], OWNER)
        self.assertEqual(len(snap["permissions"]), 3)


class TestSolanaAdapter(unittest.TestCase):

    def test_delegates(self):
        owner = "1" * 32
        delegate = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"

        def post(url, payload, timeout):
            if payload["method"] == "getBalance":
                return 200, {"jsonrpc": "2.0", "id": 1, "result": {"value": 2_000_000_000}}
            program = payload["params"][1]["programId"]
            value = [] if program.startswith("Tokenz") else [
                {"pubkey": "TA1", "account": {"data": {"parsed": {"info": {
                    "mint": "MINT1", "delegate": delegate, "delegatedAmount": {"amount": str(2 ** 64 - 1)}}}}}},
                {"pubkey": "TA2", "account": {"data": {"parsed": {"info": {"mint": "MINT2"}}}}},
            ]
            return 200, {"jsonrpc": "2.0", "id": 1, "result": {"value": value}}

        adapter = SolanaAdapter(JsonRpcTransport(["https://sol"], post=post))
        self.assertEqual(adapter.get_native_balance(owner), "2000000000")
        perms = adapter.get_permissions(owner)
        self.assertEqual(len(perms), 1)
        self.assertEqual(perms[0].kind, "token_delegate")
        self.assertEqual(perms[0].risk, "critical")
        self.assertIn("spl-token revoke TA1", perms[0].revoke["instructions"])


class TestNearAdapter(unittest.TestCase):

    def test_access_keys(self):
        class FakeNear:
            def get_account(self, account):
                return {"balance_yocto": "5000000000000000000000000"}

            def get_access_keys(self, account):
                return {"keys": [
                    {"public_key": "ed25519:full", "nonce": 1, "permission": "FullAccess",
                     "receiver_id": None, "method_names": [], "allowance": None},
                    {"public_key": "ed25519:fc", "nonce": 1, "permission": "FunctionCall",
                     "receiver_id": "app.near", "method_names": ["vote"], "allowance": "250000000000000000000000"},
                ]}

        adapter = NearAdapter(FakeNear())
        self.assertEqual(adapter.get_native_balance("alice.near"), "5000000000000000000000000")
        perms = {p.grantee: p for p in adapter.get_permissions("alice.near")}
        self.assertEqual(perms["ed25519:full"].kind, "full_access_key")
        self.assertIn(perms["ed25519:full"].risk, ("high", "critical"))
        self.assertEqual(perms["ed25519:fc"].kind, "function_call_key")
        self.assertEqual(perms["ed25519:fc"].asset, "app.near")
        self.assertEqual(perms["ed25519:fc"].revoke["method"], "DeleteKey")


if __name__ == "__main__":
    unittest.main()
