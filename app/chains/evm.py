"""Ethereum and BNB Smart Chain adapter (ERC-20 allowances, NFT operator approvals)."""

from __future__ import annotations

from eth_abi import decode, encode
from eth_hash.auto import keccak

from app.chains.base import ChainAdapter, ChainError, JsonRpcTransport, Permission

APPROVAL_TOPIC = "0x" + keccak(b"Approval(address,address,uint256)").hex()
APPROVAL_FOR_ALL_TOPIC = "0x" + keccak(b"ApprovalForAll(address,address,bool)").hex()
ALLOWANCE_SELECTOR = keccak(b"allowance(address,address)")[:4]
APPROVE_SELECTOR = keccak(b"approve(address,uint256)")[:4]
SET_APPROVAL_FOR_ALL_SELECTOR = keccak(b"setApprovalForAll(address,bool)")[:4]
IS_APPROVED_FOR_ALL_SELECTOR = keccak(b"isApprovedForAll(address,address)")[:4]
UNLIMITED_THRESHOLD = 2 ** 255  # wallets commonly approve 2**256-1


def _topic_address(address: str) -> str:
    return "0x" + "0" * 24 + address[2:].lower()


def _address_from_topic(topic: str) -> str:
    return "0x" + topic[-40:].lower()


class EvmAdapter(ChainAdapter):

    def __init__(self, network: str, transport: JsonRpcTransport, lookback_blocks: int = 200_000,
                 log_chunk: int = 50_000, known_spenders: dict | None = None):
        if network not in ("ethereum", "bnb"):
            raise ValueError("EvmAdapter supports ethereum and bnb")
        self.network = network
        self.rpc = transport
        self.lookback_blocks = lookback_blocks
        self.log_chunk = log_chunk
        self.known_spenders = {k.lower(): v for k, v in (known_spenders or {}).items()}

    # -- primitives -----------------------------------------------------------

    def get_native_balance(self, account: str) -> str:
        account = self.validate_address(account)
        return str(int(self.rpc.call("eth_getBalance", [account, "latest"]), 16))

    def _block_number(self) -> int:
        return int(self.rpc.call("eth_blockNumber", []), 16)

    def _logs(self, topics: list, from_block: int, to_block: int) -> list:
        logs = []
        start = from_block
        while start <= to_block:
            end = min(start + self.log_chunk - 1, to_block)
            logs += self.rpc.call("eth_getLogs", [{
                "fromBlock": hex(start), "toBlock": hex(end), "topics": topics}])
            start = end + 1
        return logs

    def _call(self, to: str, data: bytes) -> bytes:
        result = self.rpc.call("eth_call", [{"to": to, "data": "0x" + data.hex()}, "latest"])
        if not isinstance(result, str) or not result.startswith("0x"):
            raise ChainError("eth_call returned an unexpected value")
        return bytes.fromhex(result[2:])

    def allowance(self, token: str, owner: str, spender: str) -> int:
        raw = self._call(token, ALLOWANCE_SELECTOR + encode(["address", "address"], [owner, spender]))
        return decode(["uint256"], raw)[0] if len(raw) >= 32 else 0

    def is_approved_for_all(self, collection: str, owner: str, operator: str) -> bool:
        raw = self._call(collection, IS_APPROVED_FOR_ALL_SELECTOR + encode(["address", "address"], [owner, operator]))
        return bool(decode(["bool"], raw)[0]) if len(raw) >= 32 else False

    # -- permissions ----------------------------------------------------------

    def get_permissions(self, account: str) -> list[Permission]:
        account = self.validate_address(account)
        latest = self._block_number()
        start = max(0, latest - self.lookback_blocks)
        owner_topic = _topic_address(account)

        pairs = {}
        for log in self._logs([APPROVAL_TOPIC, owner_topic], start, latest):
            topics = log.get("topics", [])
            if len(topics) == 3:  # ERC-20 (ERC-721 Approval has 4 topics: tokenId is indexed)
                pairs[(log["address"].lower(), _address_from_topic(topics[2]))] = "erc20"
        operators = {}
        for log in self._logs([APPROVAL_FOR_ALL_TOPIC, owner_topic], start, latest):
            topics = log.get("topics", [])
            if len(topics) == 3:
                operators[(log["address"].lower(), _address_from_topic(topics[2]))] = True

        permissions = []
        for (token, spender) in sorted(pairs):
            amount = self.allowance(token, account, spender)
            if amount == 0:
                continue  # already revoked
            permissions.append(self._allowance_permission(account, token, spender, amount))
        for (collection, operator) in sorted(operators):
            if self.is_approved_for_all(collection, account, operator):
                permissions.append(self._operator_permission(account, collection, operator))
        return permissions

    def _label(self, address: str) -> str | None:
        return self.known_spenders.get(address.lower())

    def _allowance_permission(self, owner, token, spender, amount) -> Permission:
        unlimited = amount >= UNLIMITED_THRESHOLD
        known = self._label(spender)
        reasons = []
        if unlimited:
            reasons.append("Unlimited token allowance: the spender can take the full balance at any time")
        if not known:
            reasons.append("Spender is not a recognized protocol")
        risk = "critical" if unlimited and not known else "high" if unlimited else "medium" if not known else "low"
        return Permission(
            network=self.network, account=owner, kind="token_allowance", grantee=spender,
            asset=token, amount=str(amount), unlimited=unlimited, risk=risk, reasons=reasons,
            revoke={
                "method": "approve(spender, 0)",
                "to": token,
                "calldata": "0x" + (APPROVE_SELECTOR + encode(["address", "uint256"], [spender, 0])).hex(),
                "instructions": f"Send a transaction from {owner} to token {token} calling approve({spender}, 0).",
            },
            details={"spender_label": known},
        )

    def _operator_permission(self, owner, collection, operator) -> Permission:
        known = self._label(operator)
        return Permission(
            network=self.network, account=owner, kind="operator_approval", grantee=operator,
            asset=collection, unlimited=True, risk="high" if known else "critical",
            reasons=["Operator can transfer every NFT in this collection"]
            + ([] if known else ["Operator is not a recognized marketplace"]),
            revoke={
                "method": "setApprovalForAll(operator, false)",
                "to": collection,
                "calldata": "0x" + (SET_APPROVAL_FOR_ALL_SELECTOR + encode(["address", "bool"], [operator, False])).hex(),
                "instructions": f"Send a transaction from {owner} to {collection} calling setApprovalForAll({operator}, false).",
            },
            details={"operator_label": known},
        )
