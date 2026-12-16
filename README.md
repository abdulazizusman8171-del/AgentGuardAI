# AgentGuardAI 🛡️

### Universal Transaction Security Infrastructure

**Inspect first. Authorize carefully. Execute only when permitted.**

AgentGuardAI is a blockchain transaction security platform designed to inspect proposed transactions before execution.

It introduces a security inspection and authorization layer between wallets, applications, developers, AI agents, and blockchain transaction workflows.

Our mission is to make transaction security an essential part of blockchain infrastructure.

**Live Dashboard:** https://agentguardai.onrender.com/

**GitHub Repository:** https://github.com/abdulazizusman8171-del/AgentGuardAI

---

## 1. The Problem

Blockchain transactions can be irreversible. Users, applications, and autonomous agents face risks including:

- Transactions sent to malicious or unknown recipients.
- Suspicious transaction parameters.
- Excessive spending permissions.
- Duplicate transaction attempts.
- Transactions exceeding configured spending limits.
- Unauthorized wallet activity.
- Dangerous smart-contract interactions.
- Compromised or overprivileged AI agents.
- Insufficient human oversight.

Many transaction workflows depend heavily on users recognizing these risks themselves.

AgentGuardAI aims to introduce an independent security inspection layer before a transaction is authorized or executed.

## 2. Our Solution

AgentGuardAI evaluates proposed transactions and generates structured security assessments.

Depending on the configured security policies, a transaction may be:

| Decision | Meaning |
|---|---|
| PERMITTED | The transaction meets the configured security rules. |
| APPROVAL_REQUIRED | Additional authorization is required. |
| REJECTED | The transaction is blocked by security policy. |

A security assessment is not a guarantee that a transaction is safe.

The platform combines transaction inspection, security intelligence, policy enforcement, authorization workflows, and approval management.

## 3. Core Capabilities

### Pre-Execution Transaction Security

- Transaction risk evaluation.
- Recipient and transaction analysis.
- Duplicate transaction detection.
- Spending-limit checks.
- Configurable security policies.
- Structured security reports.
- Risk explanations and decision outcomes.

### Agent Authorization Engine (AAE)

The Agent Authorization Engine introduces cryptographic authorization for supported BNB Smart Chain Testnet transaction workflows.

Its security architecture includes:

- EIP-712 typed-data wallet signatures.
- Browser wallet integration through EIP-1193.
- Server-generated one-time authorization nonces.
- Nonce expiration and authenticated-session binding.
- Wallet and chain verification.
- Atomic authorization nonce and approval consumption.

Private wallet keys remain in the user's wallet and are not sent to the AgentGuardAI server.

### Human Approval Management

- Pending transaction approvals.
- Approval ownership controls.
- Transaction fingerprinting.
- Approval lifecycle management.
- Additional authorization for confirmation-required transactions.

### Security History and Intelligence

- Private transaction assessment history.
- User-level history isolation.
- Wallet security investigation.
- Access-key security analysis.
- Gas-key security analysis.
- Risk assessment and explanatory findings.

### Developer Integration

AgentGuardAI provides API-based security inspection capabilities for developers building blockchain applications and autonomous systems.

The platform includes developer authentication, API-key management, structured responses, and security analytics.

**Per-agent policies.** Each API key can carry its own limits, enforced server-side on every `/agent/inspect` call. A policy can only make a decision stricter:

| Endpoint | Purpose |
|---|---|
| `GET /developer/api-keys/{id}/policy` | Read the agent's policy and today's permitted volume |
| `PUT /developer/api-keys/{id}/policy` | Set `max_transaction_amount`, `daily_limit`, `allowed_networks` and `always_require_approval` (requires sign-in and CSRF) |

**AccessShield (multi-chain).** `POST /access-shield/scan` finds every standing permission on NEAR, Ethereum, BNB Smart Chain or Solana (allowances, NFT operators, SPL delegates, access keys), ranks it and returns revocation steps with EVM calldata. Scan history shows what changed.

**Sentinel.** Watch wallets (`/sentinel/watches`). A scheduled worker alerts by email or HMAC-signed webhook on new critical or unlimited permissions and balance drops.

**MCP server.** `python -m agentguard.mcp_server` lets Claude, Cursor and other MCP clients call AgentGuard before any transfer. See [docs/DEVELOPER_GUIDE.md](docs/DEVELOPER_GUIDE.md).

**Operations.** Backups, restore drills, retention and incident response: [docs/OPERATIONS.md](docs/OPERATIONS.md). Design and evidence: [docs/WHITEPAPER.md](docs/WHITEPAPER.md).

**Trusted recipients.** Only recipients on the signed-in user's saved list count as known. A `recipient_known` value sent by a caller or an AI agent is ignored. An agent inherits its key owner's list.

| Endpoint | Purpose |
|---|---|
| `GET /trusted-recipients` | List the user's trusted recipients |
| `POST /trusted-recipients` | Add `{network, recipient_address, label}` (requires sign-in and CSRF) |
| `DELETE /trusted-recipients/{id}` | Remove one (requires sign-in and CSRF) |

### Blockchain Integrations

AgentGuardAI is being developed with a multi-chain architecture.

Current and experimental integrations include:

- **BNB Smart Chain:** Testnet wallet authorization and V7 vault infrastructure.
- **NEAR Protocol:** Account investigation, transaction analysis, and network intelligence.

Not every security capability is currently supported on every blockchain.

---

## 4. How It Works

A typical protected transaction workflow follows these stages:

1. **Transaction proposal:** A wallet, application, developer, or agent prepares a proposed transaction.
2. **Security inspection:** AgentGuardAI evaluates the transaction against configured policies.
3. **Risk decision:** The security engine generates a structured assessment.
4. **Authorization:** Additional approval or cryptographic wallet authorization is required where applicable.
5. **Verification:** The backend verifies the authorization and applicable security conditions.
6. **Execution workflow:** The current protected execution workflow produces a simulated result.

The purpose is to identify transaction risks before irreversible blockchain actions occur.

---

## 5. Architecture

| Component | Responsibility |
|---|---|
| Dashboard | Transaction inspection, account workflows, and security history |
| API Backend | Authentication, request validation, and application services |
| Security Engine | Transaction evaluation and policy enforcement |
| Authorization Engine | Wallet authorization and approval verification |
| Data Layer | Assessment history, approvals, and application storage |
| Developer Integration | API access and developer authentication |
| Smart Contracts | Experimental BNB V7 factory and vault infrastructure |

### Technology Stack

- Python
- FastAPI
- SQLite
- JavaScript
- HTML and CSS
- Solidity
- EIP-712
- EIP-1193
- BNB Smart Chain
- NEAR Protocol integrations
- Git and GitHub
- Render

---

## 6. BNB V7 Smart Contract Infrastructure

AgentGuardAI includes an experimental BNB Smart Chain V7 contract architecture.

The current design includes:

- Vault factory.
- Individual user vaults.
- Recipient approval policies.
- Transaction and daily spending limits.
- Authorized executor controls.
- Emergency pause functionality.
- Delayed recovery mechanisms.

**Security notice:** The V7 contracts are experimental and have not been independently audited. They should not be treated as production-ready custody infrastructure.

---

## 7. Security and Privacy

Security is a central design requirement.

The platform incorporates:

- Authenticated user sessions.
- Developer API authentication.
- Private transaction-history isolation.
- One-time authorization nonces.
- Cryptographic wallet-signature verification.
- Session-bound authorization.
- Approval ownership controls.
- Atomic authorization and approval consumption.
- Server-side transaction security evaluation.
- Server-side recipient trust: callers and AI agents cannot mark a recipient as known.
- Per-agent spending policies with an atomic daily limit.
- CSRF protection on every cookie-authenticated change.

### Important Limitations

- A permitted assessment does not guarantee transaction safety.
- The current protected transaction execution workflow is simulated.
- AgentGuardAI does not currently broadcast real blockchain transactions through this workflow.
- Users must never provide seed phrases or private wallet keys to the platform.
- Wallet signatures are generated through the user's connected wallet.
- Experimental smart contracts have not been independently audited.
- External blockchain and market-data services may experience downtime.

AgentGuardAI is intended as an additional security layer, not a replacement for independent security audits, secure wallet practices, or user judgment.

---

## 8. Testing

Run the backend regression suite:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Validate frontend JavaScript:

```powershell
node --check .\app\static\app.js
```

Run the full suites the way CI does:

```powershell
python -m pytest -q                          # backend: 553 tests (16 Dec 2026)
python -m evaluation.run_risk_eval           # detection quality: 30 labelled scenarios, fails on any false negative
cd blockchain\v8-tests; npm install; npm test; npm run fuzz  # V8: 161 checks + 5,400 fuzz invariant checks
cd ..\v7-tests; npm install; npm test          # V7 contracts: 17 + 23 checks
```

GitHub Actions runs all four on every push (`.github/workflows/ci.yml`).

Focused suites cover cross-user isolation (`tests/test_cross_user_isolation.py`), server-side recipient trust (`tests/test_recipient_trust.py`), per-agent policies including concurrency (`tests/test_agent_policies.py`), BNB V7 verification, security controls and preflight integration.

Automated tests do not replace independent security audits.

---

## 9. Project Milestones

### Foundation — Core Security Engine
**Status: Completed**

- Transaction risk evaluation.
- Security policy enforcement.
- Approval management.
- Transaction history and persistence.
- Simulated execution workflow.

### NEAR Security Intelligence
**Status: Implemented**

- NEAR account investigation.
- Transaction and receipt analysis.
- Access-key and Gas Key security analysis.
- Wallet behavior intelligence.
- Network and market monitoring.

### Agent Authorization Engine
**Status: Implemented**

- EIP-712 typed-data authorization.
- EIP-1193 wallet integration.
- One-time authorization nonces.
- Session-bound authorization.
- Wallet and chain verification.
- Atomic authorization and approval consumption.

### BNB V7 Smart Contract Development
**Status: Testnet deployment achieved**

- Solidity factory contract.
- Individual personal vault contracts.
- Spending limits and recipient policies.
- Emergency pause and recovery controls.
- Security policy development through V4.

### RC1 — BNB V7 Verification Integration
**Status: Completed and deployed**

- Read-only BNB Testnet deployment verification.
- Factory and vault deployment checks.
- Wallet registration and ownership verification.
- Transaction and daily spending-limit verification.
- Pause and recovery-state checks.
- Dashboard verification panel.
- Production API verification confirmed.

The production verification endpoint reported `VERIFIED`, with `operationally_ready: true` for the configured testnet deployment.

### RC1 Quality Assurance
**Status: Passed**

- 445 backend regression tests passed in the latest reported full run.
- Focused BNB V7 verification and security-control tests passed.
- Frontend JavaScript validation performed.
- Production health endpoint confirmed healthy.

These results do not constitute an independent security audit.

---

## 10. Forward Roadmap — RC2 Multi-Chain Expansion

**Status: Planned — Next development phase**

Our next objective is to expand AgentGuardAI across multiple EVM-compatible networks while preserving existing BNB and NEAR functionality.

### RC2.1 — Network Registry

- Unified blockchain network registry.
- Supported network identifiers and chain IDs.
- Network configuration separated from security logic.
- Network identity validation.

### RC2.2 — Shared EVM RPC Adapter

- Reusable read-only EVM RPC adapter.
- Standardized blockchain connectivity.
- RPC health and chain-ID verification.
- Normalized network responses.

### RC2.3 — Base Integration

- Base Sepolia support.
- Network verification.
- Read-only wallet and transaction inspection.

### RC2.4 — Ethereum Integration

- Ethereum Sepolia support.
- Shared EVM transaction inspection.

### RC2.5 — Arbitrum and Polygon

Planned networks:

- Arbitrum Sepolia.
- Polygon Amoy.

### RC2.6 — Unified Multi-Chain Dashboard

- Network selection.
- Cross-network wallet inspection.
- Consistent security reports.
- Network-specific verification status.

### RC2.7 — Integration and Security Testing

- Network registry tests.
- RPC failure and timeout tests.
- Chain-ID mismatch tests.
- Cross-network regression tests.
- Security boundary validation.

**Note:** These are roadmap targets, not completed integrations.

---

## 11. Long-Term Development Priorities

1. Expand multi-chain transaction inspection.
2. Improve wallet and application security.
3. Strengthen AI-agent transaction authorization.
4. Expand smart-contract security policies.
5. Improve developer APIs and SDK integrations.
6. Develop enterprise transaction-security infrastructure.
7. Expand security intelligence and risk monitoring.
8. Build integrations for real-world financial and blockchain applications.

---

## 12. Contributing

AgentGuardAI is under active development.

Technical feedback, security research, integration proposals, and contributions are welcome.

Contributors should preserve existing security boundaries, including authentication, wallet authorization, nonce protection, session binding, and approval controls.

---

## 13. Project Vision

We believe transaction security should not be an afterthought.

It should exist before a transaction reaches the blockchain.

AgentGuardAI is being built toward a future where wallets, applications, developers, financial platforms, and autonomous AI agents can use an independent security layer to inspect and control transaction risk.

**AgentGuardAI — Security before execution.**

---

## 14. License

AgentGuardAI is released under the MIT License.

See [LICENSE](LICENSE) for details.