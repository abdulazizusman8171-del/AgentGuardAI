# AgentGuardAI: policy enforcement for autonomous agents that move money

*Draft whitepaper, December 2026. Technical claims in this draft are backed by tests in the public repository.
It is not a security audit.*

## Abstract

AI agents now hold wallet permissions and send blockchain transactions without a human in the loop. One poisoned
prompt, compromised plug-in or stolen key can drain funds irreversibly. AgentGuardAI puts a policy checkpoint
between agents and money. It runs **outside the model**: an agent can ask it for permission, but cannot argue
with it, rewrite it, or declare its own trust. This paper describes the threat model, the architecture, and the
evidence behind it.

## 1. The problem

Language models follow instructions found in their inputs. An agent that reads a malicious web page, email or
token description can be steered into paying an attacker, approving an unlimited token allowance, or calling an
unknown contract. Classic wallet security assumes a human reads each prompt and confirms it. Autonomous agents
remove that human. Meanwhile, permissions granted months ago (allowances, operator approvals, access keys) still
let third parties move funds without any new signature.

## 2. Threat model

| Adversary | Capability | AgentGuard control |
|---|---|---|
| Prompt-injected or compromised agent | Requests any transfer; asserts the recipient is trusted | Trust comes only from the owner's server-side list; per-agent caps, daily budget and network allowlist; human approval for anything unknown |
| Stolen agent API key | Calls the gateway as the agent | The same per-key policy; owner can revoke instantly; full activity log |
| Stale or malicious permission (allowance, delegate, access key) | Moves funds with no new signature | AccessShield finds and ranks it, with ready-made revocation steps; Sentinel alerts when a new one appears |
| Stolen vault owner key (BNB Chain V8) | Starts a recovery to the attacker | 24-hour delay; an optional guardian can cancel and freeze; the guardian can never move funds |
| Malicious recipient contract | Re-enters the vault during payment | Reentrancy guard, checks-effects-interactions, full rollback (tested) |

**Out of scope:** a compromised owner who also controls the guardian; consensus-level attacks; the owner approving
a malicious transaction after a clear warning.

## 3. Architecture

1. **Risk engine:** a deterministic evaluation of each proposed transfer covering amount limits, blocklists,
   unlimited approvals, new contracts and duplicates.
2. **Server-side trust:** the only source of "known recipient" is the owner's saved list. Claims sent by callers
   are discarded at every entry point.
3. **Agent gateway:** API keys with per-agent policies (per-transaction cap, atomic daily budget, network
   allowlist, always-approve). Policies can only tighten a decision. Every inspection is logged.
4. **Human approval:** transfers that need a person go to a private approval queue, unlocked by a personal
   approval key and bound to the exact transaction by fingerprint.
5. **AccessShield:** cross-chain discovery of standing permissions (ERC-20 allowances, NFT operators, SPL
   delegates, NEAR access keys), with risk ranking, history and revocation calldata.
6. **Sentinel:** scheduled wallet snapshots and rule-based alerts by email or HMAC-signed webhook.
7. **On-chain vaults (BNB Smart Chain):** the V8 vault enforces immutable limits, per-recipient policies,
   delayed recovery and an optional guardian in the contract itself, so protection does not depend on the API.
8. **MCP server:** a standard tool interface so any MCP-capable assistant checks with AgentGuard before transfers.

## 4. Evidence

| Claim | Evidence (automated, runs on every push) |
|---|---|
| Agents cannot self-declare trust | 14 API tests; the attack scenarios in the evaluation set |
| Detection quality | 30 labelled scenarios: 0 false negatives, 0 false positives (through the real API) |
| Tenant isolation | End-to-end tests where one logged-in user attacks another's data, with no mocks |
| Per-agent daily budget holds under concurrency | 16 parallel reservations against a fixed budget; mutation-checked |
| V8 vault correctness | 161 scenario checks plus model-based fuzzing: 900 random steps and 5,400 invariant checks per run |
| Tests catch real bugs | Deliberately injected bugs, caught by the relevant suite each time |
| Backups restore | An automated backup, disaster and restore drill |

Passing tests are not an audit. An independent review of the V8 contracts is required before mainnet use.

## 5. Limitations and roadmap

- The risk engine is rule-based. Reputation signals and threat-intelligence feeds with provenance are planned.
- Sentinel polls rather than streams; the interval bounds detection latency.
- The current deployment is single-instance SQLite. A move to Postgres would add separate workers and higher availability.
- Ethereum and Solana support covers permissions and monitoring. Vault contracts exist for BNB Smart Chain only.

## 6. Conclusion

Autonomous agents need the same thing human treasuries have always needed: limits they cannot override,
approvals for the unusual, and visibility into who can move the money. AgentGuardAI provides these as an external
checkpoint that the agent can consult but not control.
