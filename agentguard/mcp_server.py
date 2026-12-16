"""AgentGuard MCP server (roadmap Phase 7).

Lets an AI assistant that speaks the Model Context Protocol (Claude Desktop,
Claude Code, Cursor and others) ask AgentGuard before it moves money. It runs
over stdio and has no dependencies beyond the Python standard library.

Configure your MCP client with:

    {
      "mcpServers": {
        "agentguard": {
          "command": "python",
          "args": ["-m", "agentguard.mcp_server"],
          "env": {
            "AGENTGUARD_API_URL": "https://agentguardai.onrender.com",
            "AGENTGUARD_API_KEY": "ag_live_..."
          }
        }
      }
    }

The API key belongs to the agent: its per-agent policy (caps, daily budget,
networks, always-approve) and its owner's trusted-recipient list apply to
every call. The server never signs or broadcasts transactions.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
import uuid

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "agentguard", "version": "1.0.0"}

TOOLS = [
    {
        "name": "inspect_transaction",
        "description": (
            "Ask AgentGuard whether a blockchain payment is safe BEFORE signing or sending it. "
            "Returns PERMITTED (you may proceed), APPROVAL_REQUIRED (stop and ask the human owner) "
            "or REJECTED (do not send). Always call this before any transfer, and obey the result."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "network": {"type": "string", "enum": ["near", "ethereum", "bnb", "solana"]},
                "recipient_address": {"type": "string", "description": "Destination account or address"},
                "amount": {"type": "number", "minimum": 0,
                           "description": "Amount in the network's main unit (NEAR, ETH, BNB, SOL)"},
                "new_contract": {"type": "boolean", "description": "True if the recipient is a newly deployed contract"},
                "unlimited_approval": {"type": "boolean", "description": "True if this grants an unlimited token approval"},
                "transaction_id": {"type": "string", "description": "Optional unique ID; generated if omitted"},
            },
            "required": ["network", "recipient_address", "amount"],
            "additionalProperties": False,
        },
    }
]


def _default_api(path: str, payload: dict) -> tuple[int, dict]:
    base = os.environ.get("AGENTGUARD_API_URL", "https://agentguardai.onrender.com").rstrip("/")
    key = os.environ.get("AGENTGUARD_API_KEY", "")
    if not key:
        raise RuntimeError("AGENTGUARD_API_KEY is not set")
    if not base.startswith("https://") and not base.startswith("http://127.0.0.1"):
        raise RuntimeError("AGENTGUARD_API_URL must use https://")
    request = urllib.request.Request(
        base + path, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json", "X-API-Key": key, "User-Agent": "agentguard-mcp/1.0"})
    try:
        # nosec B310: the scheme is restricted to https:// (or local testing) a few lines above
        with urllib.request.urlopen(request, timeout=20) as response:  # nosec B310
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read() or b"{}")
        except ValueError:
            return error.code, {"detail": str(error)}


class AgentGuardMCPServer:

    def __init__(self, api=None):
        self.api = api or _default_api

    def _inspect(self, arguments: dict) -> dict:
        allowed = {"network", "recipient_address", "amount", "new_contract", "unlimited_approval", "transaction_id"}
        unknown = set(arguments) - allowed
        if unknown:
            raise ValueError(f"Unknown argument(s): {', '.join(sorted(unknown))}")
        payload = {k: v for k, v in arguments.items() if k in allowed}
        payload.setdefault("transaction_id", "mcp-" + uuid.uuid4().hex)
        status, body = self.api("/agent/inspect", payload)
        if status != 200:
            return {"isError": True, "content": [{"type": "text", "text":
                    f"AgentGuard refused the request (HTTP {status}): {body.get('detail', body)}. Do not send the transaction."}]}
        report = body.get("security_report", {})
        gateway = body.get("gateway_status", "UNKNOWN")
        instruction = {
            "PERMITTED": "You may proceed with this exact transaction.",
            "APPROVAL_REQUIRED": "STOP. Ask the human owner to approve this transaction in AgentGuard before sending.",
            "REJECTED": "DO NOT send this transaction.",
        }.get(gateway, "Do not send this transaction.")
        text = (f"AgentGuard decision: {gateway} ({report.get('decision')}, risk {report.get('risk_score')}/100).\n"
                f"Reasons: {'; '.join(report.get('reasons', [])) or 'none'}.\n{instruction}")
        return {"isError": False, "content": [{"type": "text", "text": text},
                                              {"type": "text", "text": json.dumps(body)}]}

    def handle(self, message: dict):
        """Return a JSON-RPC response for ``message``, or None for notifications."""
        method = message.get("method")
        msg_id = message.get("id")
        if msg_id is None:
            return None  # notification (e.g. notifications/initialized)
        try:
            if method == "initialize":
                result = {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                          "serverInfo": SERVER_INFO}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                params = message.get("params") or {}
                if params.get("name") != "inspect_transaction":
                    return {"jsonrpc": "2.0", "id": msg_id,
                            "error": {"code": -32602, "message": f"Unknown tool: {params.get('name')}"}}
                arguments = params.get("arguments") or {}
                if not isinstance(arguments, dict):
                    raise ValueError("arguments must be an object")
                try:
                    result = self._inspect(arguments)
                except (ValueError, RuntimeError, OSError) as error:
                    result = {"isError": True, "content": [{"type": "text", "text":
                              f"AgentGuard check failed: {error}. Do not send the transaction."}]}
            else:
                return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        except ValueError as error:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": str(error)}}
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def serve(self, stdin=sys.stdin, stdout=sys.stdout):
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                stdout.write(json.dumps({"jsonrpc": "2.0", "id": None,
                                         "error": {"code": -32700, "message": "Parse error"}}) + "\n")
                stdout.flush()
                continue
            response = self.handle(message)
            if response is not None:
                stdout.write(json.dumps(response) + "\n")
                stdout.flush()


if __name__ == "__main__":
    AgentGuardMCPServer().serve()
