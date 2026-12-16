"""NEAR adapter built on the existing NearRPCClient and access-key analyzer."""

from __future__ import annotations

from app.access_key_analyzer import analyze_access_key
from app.chains.base import ChainAdapter, ChainError, Permission

_RISK = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


class NearAdapter(ChainAdapter):
    network = "near"

    def __init__(self, client):
        self.client = client

    def get_native_balance(self, account: str) -> str:
        account = self.validate_address(account)
        try:
            data = self.client.get_account(account)
        except Exception as error:
            raise ChainError(f"NEAR account lookup failed: {error}") from error
        amount = data.get("balance_yocto") if isinstance(data, dict) else None
        if not isinstance(amount, str) or not amount.isdigit():
            raise ChainError("NEAR account returned no balance")
        return amount

    def get_permissions(self, account: str) -> list[Permission]:
        account = self.validate_address(account)
        try:
            data = self.client.get_access_keys(account)
        except Exception as error:
            raise ChainError(f"NEAR access-key lookup failed: {error}") from error
        keys = data.get("keys", []) if isinstance(data, dict) else data
        permissions = []
        for key in keys or []:
            raw = key
            try:
                analysis = analyze_access_key(raw)
            except ValueError:
                continue
            perm = raw.get("permission")
            full = perm in ("FullAccess", "GasKeyFullAccess")
            receiver = raw.get("receiver_id")
            permissions.append(Permission(
                network="near", account=account,
                kind="full_access_key" if full else "function_call_key",
                grantee=raw["public_key"], asset=receiver,
                amount=analysis.get("allowance_near"),
                unlimited=full or bool(analysis.get("allowance_unlimited")),
                risk=_RISK.get(str(analysis.get("risk_level", "")).upper(), "medium"),
                reasons=list(analysis.get("reasons", [])),
                revoke={
                    "method": "DeleteKey",
                    "instructions": f"Sign a DeleteKey action for {raw['public_key']} on {account} "
                                    f"(e.g. `near account delete-key {account} {raw['public_key']}`). "
                                    "Keep at least one full-access key you control.",
                },
                details={"receiver_id": receiver, "risk_score": analysis.get("risk_score")},
            ))
        return permissions
