"""Multi-chain adapter layer (roadmap Phase 5).

Every supported chain exposes the same small interface (``ChainAdapter``) so that
AccessShield, Sentinel and the risk engine can work on NEAR, Ethereum, BNB Smart
Chain and Solana without chain-specific code of their own.
"""

from app.chains.base import (
    ChainAdapter,
    ChainError,
    JsonRpcTransport,
    Permission,
    normalize_network,
    validate_address,
    SUPPORTED_NETWORKS,
)
from app.chains.registry import get_adapter

__all__ = [
    "ChainAdapter",
    "ChainError",
    "JsonRpcTransport",
    "Permission",
    "SUPPORTED_NETWORKS",
    "get_adapter",
    "normalize_network",
    "validate_address",
]
