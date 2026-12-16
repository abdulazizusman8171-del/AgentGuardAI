"""Solana adapter (SPL token delegates)."""

from __future__ import annotations

from app.chains.base import ChainAdapter, ChainError, JsonRpcTransport, Permission

TOKEN_PROGRAMS = (
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",  # SPL Token
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",  # Token-2022
)
U64_MAX = 2 ** 64 - 1


class SolanaAdapter(ChainAdapter):
    network = "solana"

    def __init__(self, transport: JsonRpcTransport, known_delegates: dict | None = None):
        self.rpc = transport
        self.known_delegates = dict(known_delegates or {})

    def get_native_balance(self, account: str) -> str:
        account = self.validate_address(account)
        result = self.rpc.call("getBalance", [account, {"commitment": "finalized"}])
        value = result.get("value") if isinstance(result, dict) else None
        if not isinstance(value, int):
            raise ChainError("getBalance returned an unexpected value")
        return str(value)

    def get_permissions(self, account: str) -> list[Permission]:
        account = self.validate_address(account)
        permissions = []
        for program in TOKEN_PROGRAMS:
            result = self.rpc.call("getTokenAccountsByOwner", [
                account, {"programId": program}, {"encoding": "jsonParsed", "commitment": "finalized"}])
            for entry in (result or {}).get("value", []):
                info = (((entry.get("account") or {}).get("data") or {}).get("parsed") or {}).get("info") or {}
                delegate = info.get("delegate")
                if not delegate:
                    continue
                delegated = (info.get("delegatedAmount") or {}).get("amount", "0")
                amount = int(delegated) if str(delegated).isdigit() else 0
                if amount == 0:
                    continue
                unlimited = amount >= U64_MAX // 2
                known = self.known_delegates.get(delegate)
                reasons = []
                if unlimited:
                    reasons.append("Delegate can move effectively the whole token balance")
                if not known:
                    reasons.append("Delegate is not a recognized program")
                risk = "critical" if unlimited and not known else "high" if unlimited else "medium" if not known else "low"
                token_account = entry.get("pubkey")
                permissions.append(Permission(
                    network="solana", account=account, kind="token_delegate", grantee=delegate,
                    asset=info.get("mint"), amount=str(amount), unlimited=unlimited, risk=risk, reasons=reasons,
                    revoke={
                        "method": "spl-token revoke",
                        "instructions": f"Run `spl-token revoke {token_account}` with the owner wallet, "
                                        f"or use a wallet's revoke option for token account {token_account}.",
                    },
                    details={"token_account": token_account, "delegate_label": known, "program": program},
                ))
        return permissions
