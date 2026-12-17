"""Build chain adapters from environment configuration.

RPC endpoints are configured per network as comma-separated https URLs, tried in order:

    AGENTGUARD_RPC_ETHEREUM=https://primary.example,https://backup.example
    AGENTGUARD_RPC_BNB=...
    AGENTGUARD_RPC_SOLANA=...

Public defaults are used when a variable is not set. NEAR uses the existing
NearRPCClient configuration.
"""

from __future__ import annotations

import os

from app.chains.base import JsonRpcTransport, normalize_network

DEFAULT_RPC = {
    "ethereum": ["https://ethereum-rpc.publicnode.com", "https://eth.llamarpc.com"],
    "bnb": ["https://bsc-dataseed.bnbchain.org", "https://bsc-rpc.publicnode.com"],
    "solana": ["https://api.mainnet-beta.solana.com", "https://solana-rpc.publicnode.com"],
}

# Well-known spenders/operators/delegates. Extend via deployment config as needed.
KNOWN_SPENDERS = {
    "ethereum": {
        "0x000000000022d473030f116ddee9f6b43ac78ba3": "Uniswap Permit2",
        "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45": "Uniswap SwapRouter02",
        "0x1e0049783f008a0085193e00003d00cd54003c71": "OpenSea Conduit",
    },
    "bnb": {
        "0x10ed43c718714eb63d5aa57b78b54704e256024e": "PancakeSwap Router v2",
        "0x000000000022d473030f116ddee9f6b43ac78ba3": "Uniswap Permit2",
    },
}


def rpc_urls(network: str) -> list[str]:
    configured = os.environ.get(f"AGENTGUARD_RPC_{network.upper()}", "")
    urls = [u.strip() for u in configured.split(",") if u.strip()]
    return urls or DEFAULT_RPC[network]


def get_adapter(network: str, transport: JsonRpcTransport | None = None, near_client=None):
    network = normalize_network(network)
    if network == "near":
        from app.chains.near import NearAdapter
        if near_client is None:
            from app.near_client import NearRPCClient
            near_client = NearRPCClient(network="mainnet")
        return NearAdapter(near_client)
    transport = transport or JsonRpcTransport(rpc_urls(network))
    if network in ("ethereum", "bnb"):
        from app.chains.evm import EvmAdapter
        return EvmAdapter(network, transport, known_spenders=KNOWN_SPENDERS.get(network))
    from app.chains.solana import SolanaAdapter
    return SolanaAdapter(transport)
