"""Shared types, address validation and a failover JSON-RPC transport."""

from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Optional

import httpx

SUPPORTED_NETWORKS = ("near", "ethereum", "bnb", "solana")

_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class ChainError(Exception):
    """A chain could not be reached or returned an unusable answer."""


def normalize_network(network: Any) -> str:
    if not isinstance(network, str) or network.strip().lower() not in SUPPORTED_NETWORKS:
        raise ValueError("Unsupported blockchain network")
    return network.strip().lower()


def _is_base58_pubkey(value: str) -> bool:
    if not 32 <= len(value) <= 44 or any(ch not in _BASE58 for ch in value):
        return False
    number = 0
    for ch in value:
        number = number * 58 + _BASE58.index(ch)
    leading_zeros = len(value) - len(value.lstrip("1"))
    return leading_zeros + (number.bit_length() + 7) // 8 == 32


def validate_address(network: str, address: Any) -> str:
    """Validate an account/address for ``network`` and return its canonical form."""
    network = normalize_network(network)
    if not isinstance(address, str):
        raise ValueError("Address must be text")
    address = address.strip()
    if network == "near":
        address = address.lower()
        if not re.fullmatch(r"[a-z0-9]+(?:[-_.][a-z0-9]+)*", address) or not 2 <= len(address) <= 64:
            raise ValueError("Invalid NEAR account ID")
        return address
    if network in ("ethereum", "bnb"):
        if not re.fullmatch(r"0x[a-fA-F0-9]{40}", address):
            raise ValueError("Invalid EVM address")
        return address.lower()
    if not _is_base58_pubkey(address):
        raise ValueError("Invalid Solana address")
    return address


@dataclass
class Permission:
    """One standing permission an account has granted to someone else."""

    network: str
    account: str
    kind: str  # full_access_key | function_call_key | token_allowance | operator_approval | token_delegate
    grantee: str
    asset: Optional[str] = None
    amount: Optional[str] = None
    unlimited: bool = False
    risk: str = "low"  # critical | high | medium | low
    reasons: list = field(default_factory=list)
    revoke: dict = field(default_factory=dict)
    details: dict = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.network}|{self.kind}|{self.grantee}|{self.asset or ''}"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["key"] = self.key
        return data


class JsonRpcTransport:
    """JSON-RPC over HTTPS with failover across several endpoints (Phase 9: RPC redundancy).

    Endpoints are tried in order; a network error, timeout, HTTP 429/5xx or a
    malformed body moves on to the next endpoint. A JSON-RPC ``error`` from a
    healthy node is a real answer and is raised immediately as ``ChainError``.
    """

    def __init__(self, urls: list[str], timeout: float = 15.0,
                 post: Optional[Callable[..., Any]] = None):
        if not urls:
            raise ValueError("At least one RPC URL is required")
        for url in urls:
            if not isinstance(url, str) or not url.startswith("https://"):
                raise ValueError("RPC URLs must use https://")
        self.urls = list(urls)
        self.timeout = timeout
        self._post = post or self._httpx_post
        self._id = 0
        self.last_errors: list[str] = []

    def _httpx_post(self, url, payload, timeout):
        response = httpx.post(url, json=payload, timeout=timeout)
        return response.status_code, response.json()

    def call(self, method: str, params: Any) -> Any:
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}
        self.last_errors = []
        for url in self.urls:
            try:
                status, body = self._post(url, payload, self.timeout)
            except Exception as error:  # network failure -> next endpoint
                self.last_errors.append(f"{url}: {type(error).__name__}")
                continue
            if status == 429 or status >= 500 or not isinstance(body, dict):
                self.last_errors.append(f"{url}: HTTP {status}")
                continue
            if body.get("error"):
                message = body["error"].get("message") if isinstance(body["error"], dict) else body["error"]
                raise ChainError(f"{method} failed: {message}")
            if "result" not in body:
                self.last_errors.append(f"{url}: no result")
                continue
            return body["result"]
        raise ChainError(f"All RPC endpoints failed for {method}: " + "; ".join(self.last_errors))


class ChainAdapter:
    """Interface every chain implements."""

    network: str = ""

    def validate_address(self, address: str) -> str:
        return validate_address(self.network, address)

    def get_native_balance(self, account: str) -> str:
        """Balance in the chain's base unit (wei, lamports, yoctoNEAR) as a decimal string."""
        raise NotImplementedError

    def get_permissions(self, account: str) -> list[Permission]:
        raise NotImplementedError

    def snapshot(self, account: str) -> dict:
        """State Sentinel compares between polls."""
        account = self.validate_address(account)
        return {
            "network": self.network,
            "account": account,
            "balance": self.get_native_balance(account),
            "permissions": [p.to_dict() for p in self.get_permissions(account)],
            "taken_at": int(time.time()),
        }
