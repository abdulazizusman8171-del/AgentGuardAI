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

The backend regression suite can be executed using:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Validate the frontend JavaScript:

```powershell
node --check .\app\static\app.js
```

The latest reported backend regression run completed with **430 passing tests on November 30, 2026**.

Passing automated tests do not establish that the platform is free from vulnerabilities or independently audited.

---

## 9. Project Roadmap

Our long-term objective is to develop AgentGuardAI into universal transaction security infrastructure.

Key development priorities include:

1. Expand multi-chain transaction inspection.
2. Improve wallet and application security.
3. Strengthen AI-agent transaction authorization.
4. Expand smart-contract security policies.
5. Improve developer APIs and SDK integrations.
6. Develop enterprise transaction-security infrastructure.
7. Expand security intelligence and risk monitoring.
8. Build integrations for real-world financial and blockchain applications.

---

## 10. Contributing

AgentGuardAI is under active development.

Technical feedback, security research, integration proposals, and contributions are welcome.

Contributors should preserve the existing security boundaries. Authentication, wallet authorization, nonce protection, session binding, and approval controls must not be weakened.

---

## 11. Project Vision

We believe transaction security should not be an afterthought.

It should exist before a transaction reaches the blockchain.

AgentGuardAI is being built toward a future where wallets, applications, developers, financial platforms, and autonomous AI agents can use an independent security layer to inspect and control transaction risk.

**AgentGuardAI — Security before execution.**

---

## 12. License

AgentGuardAI is released under the MIT License.

See [LICENSE](LICENSE) for details.
