# AgentGuardAI developer guide

AgentGuardAI is a security checkpoint between AI agents and money. Your agent asks AgentGuard before every
blockchain transfer and obeys the answer: **PERMITTED**, **APPROVAL_REQUIRED** (a human must approve) or
**REJECTED**. AgentGuard never signs or broadcasts transactions.

Base URL: `https://agentguardai.onrender.com`

## 1. Quick start (5 minutes)

1. Create an account in the dashboard and verify your email.
2. **Developer Platform → API keys → Create key.** Copy the key (`ag_live_…`); it is shown once.
3. Optional: click **Limits** next to the key to give this agent its own caps, or apply a template (section 4).
4. Add the recipients your agent may pay without asking: tick **Trust this recipient** when you inspect a
   transaction in the dashboard, or use `POST /trusted-recipients`.
5. Call `/agent/inspect` before every transfer:

```bash
curl -X POST https://agentguardai.onrender.com/agent/inspect \
  -H "X-API-Key: ag_live_..." -H "Content-Type: application/json" \
  -d '{"transaction_id":"order-1042","network":"near","amount":0.5,"recipient_address":"bob.near"}'
```

```json
{
  "gateway_status": "PERMITTED",
  "recommended_action": "SIMULATED_EXECUTION_ELIGIBLE",
  "human_approval_required": false,
  "security_report": {"decision": "ALLOW", "risk_score": 0, "reasons": []}
}
```

**The rule for your agent:** send only on `PERMITTED`. On `APPROVAL_REQUIRED`, stop and tell the human. On
`REJECTED`, never send.

## 2. What decides the answer

| Check | Where it is set | Can the agent change it? |
|---|---|---|
| Recipient trust | The owner's trusted-recipient list (server-side) | **No.** A `recipient_known` sent by the agent is ignored. |
| Spending limit, blocklist, unlimited approvals, new contracts | Risk engine | No |
| Per-agent caps, daily budget, networks, always-approve | The key's policy (owner only) | No |
| Duplicate protection | Each `transaction_id` can be inspected once | No |

`new_contract` and `unlimited_approval` are optional flags that can only make a decision stricter.

## 3. Endpoints

All dashboard endpoints use the session cookie and, for changes, the `X-CSRF-Token` header. Agents use `X-API-Key`.

| Method and path | Auth | Purpose |
|---|---|---|
| `POST /agent/inspect` | API key | Check a transfer before sending (section 1) |
| `POST /evaluate` | none | Public risk check; recipients are always treated as unknown |
| `GET/POST /trusted-recipients`, `DELETE /trusted-recipients/{id}` | session (+CSRF) | Manage the owner's trusted recipients |
| `GET/PUT /developer/api-keys/{id}/policy` | session (+CSRF) | Read or set an agent's limits, or `{"template": "<name>"}` |
| `GET /agent-policy-templates` | none | List ready-made policies |
| `GET /developer/api-keys/{id}/activity` | session | The agent's inspection log and a status summary |
| `POST /approvals`, `POST /approvals/{id}/approve`, `GET /approvals` | session + approval key | Human approval workflow |
| `POST /access-shield/scan` | session + CSRF | Scan a wallet's standing permissions (section 6) |
| `GET /access-shield/scans`, `GET /access-shield/scans/{id}` | session | Scan history with changes since the previous scan |
| `POST/GET /sentinel/watches`, `DELETE /sentinel/watches/{id}` | session (+CSRF) | Manage monitored wallets (section 7) |
| `GET /sentinel/alerts`, `POST /sentinel/alerts/{id}/acknowledge` | session (+CSRF) | Alerts |
| `GET /sentinel/status` | session | Monitoring worker health |
| `GET /health`, `GET /health/ready` | none | Liveness and readiness |

Supported networks: `near`, `ethereum`, `bnb`, `solana`. Every response carries an `X-Request-ID`; quote it when you report a problem.

## 4. Per-agent policies

```bash
curl -X PUT https://agentguardai.onrender.com/developer/api-keys/42/policy \
  -H "Content-Type: application/json" -H "X-CSRF-Token: <token>" --cookie "<session>" \
  -d '{"max_transaction_amount":0.5,"daily_limit":2,"allowed_networks":["near"],"always_require_approval":false}'
```

| Template | Use for | Per tx | Per day | Networks | Always approve |
|---|---|---|---|---|---|
| `read_only_analyst` | Research agents | — | — | all | yes |
| `small_payments_bot` | Tips, micro-payments | 0.5 | 2 | all | no |
| `treasury_assistant` | Paying known suppliers | 5 | 20 | all | no |
| `near_only_trader` | Trading on NEAR only | 2 | 10 | NEAR | no |

The daily budget counts only **PERMITTED** amounts. It holds under parallel requests, and it resets at 00:00 UTC.

## 5. MCP integration (Claude, Cursor and other MCP clients)

```json
{
  "mcpServers": {
    "agentguard": {
      "command": "python",
      "args": ["-m", "agentguard.mcp_server"],
      "env": {"AGENTGUARD_API_URL": "https://agentguardai.onrender.com", "AGENTGUARD_API_KEY": "ag_live_..."}
    }
  }
}
```

The server exposes one tool, `inspect_transaction`. Its description tells the model to call it before every
transfer and to obey the result. Unknown arguments, such as a smuggled `recipient_known`, are refused.

## 6. AccessShield: who can move a wallet's funds?

`POST /access-shield/scan` with `{"network":"ethereum","account":"0x…"}` returns every standing permission:

- **EVM chains:** ERC-20 allowances and NFT operator approvals.
- **Solana:** SPL token delegates.
- **NEAR:** access keys.

Each permission is ranked from critical to low. The response includes a `revocation_plan`, which carries
ready-to-sign `calldata` on EVM chains, and `changes` since your previous scan of the same wallet. Scans are private
to your account and limited to 30 per hour.

## 7. Sentinel: continuous monitoring

`POST /sentinel/watches` with `{"network","account","label","rules","webhook_url","email_alerts"}`.

| Rule | Default | Alerts when |
|---|---|---|
| `new_critical_permission` | on | A new permission rated critical appears |
| `new_unlimited_permission` | on | A new unlimited allowance, operator or full-access key appears |
| `balance_drop_percent` | 20 | The native balance falls by at least this percentage between checks |
| `any_new_permission` | off | Any new permission appears |
| `permission_revoked` | off | A permission disappears (to confirm a revocation) |

**Webhooks** (https only, public hosts) are signed. Verify them like this:

```python
import hashlib, hmac
expected = hmac.new(secret.encode(), f"{timestamp}.".encode() + raw_body, hashlib.sha256).hexdigest()
assert hmac.compare_digest("sha256=" + expected, request.headers["X-AgentGuard-Signature"])
```

Reject requests whose `X-AgentGuard-Timestamp` is more than 5 minutes old.

## 8. Errors

| HTTP status | Meaning | What your agent should do |
|---|---|---|
| 400 | Invalid input (address, amount, network) | Fix the request; do not send the transfer |
| 401 | Missing, invalid or revoked API key | Stop; ask the owner |
| 403 | CSRF token missing (dashboard calls) | Send `X-CSRF-Token` |
| 404 | Not found, or not yours | — |
| 429 | Rate limit | Back off, then retry |
| 502 | A blockchain RPC is unavailable (AccessShield) | Retry later |

When in doubt, do not send.
