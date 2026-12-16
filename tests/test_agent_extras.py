"""Phase 7 extras: agent activity log, policy templates and the MCP server."""

import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from agentguard.mcp_server import AgentGuardMCPServer
from app import api
from app.auth import hash_password
from app.storage import SQLiteTransactionTracker

PASSWORD = "AgentExtrasPassword123!"


class TestActivityAndTemplates(unittest.TestCase):

    def setUp(self):
        os.environ["AGENTGUARD_COOKIE_SECURE"] = "false"
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tracker = SQLiteTransactionTracker(Path(self.temp_dir.name) / "extras.db")
        api.tracker = self.tracker
        api.BLOCKED_RECIPIENTS = []
        self.clients = []
        self.owner, self.owner_id = self._login("owner-extras@example.com")
        self.other, _ = self._login("other-extras@example.com")
        self.tracker.add_trusted_recipient(self.owner_id, "near", "bob.near", "Bob", int(time.time()))
        created = self.owner.post("/developer/api-keys", json={"name": "bot"}, headers=self._csrf(self.owner)).json()
        self.key_id, self.key = created["id"], created["api_key"]
        self.agent = TestClient(api.app)
        self.clients.append(self.agent)

    def tearDown(self):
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
        return client, user_id

    def _csrf(self, client):
        return {"X-CSRF-Token": client.cookies.get("agentguard_csrf")}

    def _inspect(self, n, amount=0.3, recipient="bob.near"):
        return self.agent.post("/agent/inspect", json={"transaction_id": f"extra-{n}", "network": "near",
                                                       "amount": amount, "recipient_address": recipient},
                               headers={"X-API-Key": self.key}).json()

    def test_activity_log_records_every_inspection(self):
        self._inspect(1)
        self._inspect(2, recipient="drainer-contract.near")
        response = self.owner.get(f"/developer/api-keys/{self.key_id}/activity").json()
        self.assertEqual([a["transaction_id"] for a in response["activity"]], ["extra-2", "extra-1"])
        self.assertEqual(response["summary"], {"APPROVAL_REQUIRED": 1, "PERMITTED": 1})
        self.assertIn("Recipient is not recognized", response["activity"][0]["reasons"])

    def test_activity_is_private(self):
        self._inspect(1)
        self.assertEqual(self.other.get(f"/developer/api-keys/{self.key_id}/activity").status_code, 404)

    def test_templates(self):
        templates = self.owner.get("/agent-policy-templates").json()["templates"]
        self.assertIn("small_payments_bot", templates)
        applied = self.owner.put(f"/developer/api-keys/{self.key_id}/policy", json={"template": "small_payments_bot"},
                                 headers=self._csrf(self.owner))
        self.assertEqual(applied.status_code, 200, applied.text)
        self.assertEqual(applied.json()["policy"]["max_transaction_amount"], 0.5)
        self.assertEqual(self._inspect(3, amount=0.6)["gateway_status"], "REJECTED")
        readonly = self.owner.put(f"/developer/api-keys/{self.key_id}/policy", json={"template": "read_only_analyst"},
                                  headers=self._csrf(self.owner))
        self.assertTrue(readonly.json()["policy"]["always_require_approval"])
        self.assertEqual(self._inspect(4)["gateway_status"], "APPROVAL_REQUIRED")
        bad = self.owner.put(f"/developer/api-keys/{self.key_id}/policy", json={"template": "yolo"},
                             headers=self._csrf(self.owner))
        self.assertEqual(bad.status_code, 400)

    def test_mcp_server_against_real_api(self):
        def real_api(path, payload):
            response = self.agent.post(path, json=payload, headers={"X-API-Key": self.key})
            return response.status_code, response.json()

        server = AgentGuardMCPServer(api=real_api)

        def call(args):
            return server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                  "params": {"name": "inspect_transaction", "arguments": args}})["result"]

        trusted = call({"network": "near", "recipient_address": "bob.near", "amount": 0.2})
        self.assertIn("PERMITTED", trusted["content"][0]["text"])
        rogue = call({"network": "near", "recipient_address": "drainer-contract.near", "amount": 0.2})
        self.assertIn("APPROVAL_REQUIRED", rogue["content"][0]["text"])
        log = self.owner.get(f"/developer/api-keys/{self.key_id}/activity").json()["activity"]
        self.assertEqual(len(log), 2)


class TestMcpServer(unittest.TestCase):

    def run_session(self, messages, api_fn):
        server = AgentGuardMCPServer(api=api_fn)
        stdin = io.StringIO("\n".join(json.dumps(m) for m in messages) + "\n")
        stdout = io.StringIO()
        server.serve(stdin, stdout)
        return [json.loads(line) for line in stdout.getvalue().splitlines()]

    def test_protocol_flow(self):
        calls = []

        def fake_api(path, payload):
            calls.append((path, payload))
            return 200, {"gateway_status": "APPROVAL_REQUIRED",
                         "security_report": {"decision": "REQUIRE_CONFIRMATION", "risk_score": 25,
                                             "reasons": ["Recipient is not recognized"]}}

        out = self.run_session([
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "inspect_transaction", "arguments": {
                "network": "near", "recipient_address": "drainer.near", "amount": 1}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "send_money", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 5, "method": "nonexistent"},
        ], fake_api)
        self.assertEqual([m["id"] for m in out], [1, 2, 3, 4, 5])  # notification got no reply
        self.assertEqual(out[0]["result"]["serverInfo"]["name"], "agentguard")
        self.assertEqual(out[1]["result"]["tools"][0]["name"], "inspect_transaction")
        text = out[2]["result"]["content"][0]["text"]
        self.assertIn("APPROVAL_REQUIRED", text)
        self.assertIn("STOP", text)
        self.assertTrue(calls[0][1]["transaction_id"].startswith("mcp-"))
        self.assertEqual(out[3]["error"]["code"], -32602)
        self.assertEqual(out[4]["error"]["code"], -32601)

    def test_api_refusal_and_bad_arguments_tell_agent_not_to_send(self):
        out = self.run_session([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "inspect_transaction", "arguments": {
                "network": "near", "recipient_address": "x.near", "amount": 1}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "inspect_transaction", "arguments": {
                "network": "near", "recipient_address": "x.near", "amount": 1, "recipient_known": True}}},
        ], lambda path, payload: (401, {"detail": "Invalid or revoked AgentGuard API key."}))
        self.assertTrue(out[0]["result"]["isError"])
        self.assertIn("Do not send", out[0]["result"]["content"][0]["text"])
        # the agent cannot smuggle in a trust claim through the MCP tool
        self.assertTrue(out[1]["result"]["isError"])
        self.assertIn("recipient_known", out[1]["result"]["content"][0]["text"])

    def test_parse_error(self):
        server = AgentGuardMCPServer(api=lambda p, b: (200, {}))
        stdout = io.StringIO()
        server.serve(io.StringIO("{not json\n"), stdout)
        self.assertEqual(json.loads(stdout.getvalue())["error"]["code"], -32700)

    def test_runs_as_module_over_stdio(self):
        root = Path(__file__).resolve().parent.parent
        proc = subprocess.run(
            [sys.executable, "-m", "agentguard.mcp_server"], cwd=root, capture_output=True, text=True, timeout=30,
            input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n",
            env={**os.environ, "AGENTGUARD_API_KEY": ""})
        self.assertEqual(json.loads(proc.stdout)["result"]["tools"][0]["name"], "inspect_transaction")


if __name__ == "__main__":
    unittest.main()
