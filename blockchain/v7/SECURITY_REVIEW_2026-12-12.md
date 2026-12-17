# AgentGuard V7 security review (internal, 2026-12-12)

Scope: `AgentGuardVaultV7.sol` and `AgentGuardFactoryV7.sol`, as deployed on BNB Smart Chain Testnet
(chain 97): factory `0xE570FC4c90224DEd39360539d1b334bAffC9448C`, vault `0x1f6bd4D8651e9439a69C400DE6314367eaF97c57`.
This is an internal engineering review, not an independent audit.

## Source and deployment consistency

| Check | Result |
|---|---|
| Repository source equals the recorded deployment input (`artifacts/v7/input.json`) | **Match** (both files, character for character) |
| Deployed bytecode equals repository source | **Verified 16 Dec 2026 (solc 0.8.24, BSC testnet).** Vault 0x1f6b…7c57: exact match. Factory 0xE570…448C: executable code identical; only the embedded metadata fingerprint of the vault creation code differs, i.e. the vault file at deploy time differed in comments/whitespace only. Re-run with `node blockchain/v7-tests/verify-bytecode-v7.js`. |

## Test results

| Suite | Result |
|---|---|
| `security-tests.js` (functional security) | 17/17 pass, after a test-harness fix (see below) |
| `security-tests-adversarial.js` (reentrancy, rejecting recipients, recovery failure) | 23/23 pass |

**Harness fix:** `expectRevert` in `security-tests.js` did not wait for the transaction receipt. Ganache accepted the
over-limit transaction and reverted it on-chain, so the test wrongly reported "Recipient daily spending limit is enforced"
as failing. The contract was always correct: a direct `staticCall` reverts with `Recipient daily limit`. The helper now
waits for the receipt, and the leftover DEBUG logging was removed.

## Findings

| # | Severity | Finding | Status |
|---|---|---|---|
| V7-1 | **High (key compromise)** | `setLimits` lets the owner raise both limits at once, with no delay. A stolen owner key can raise the limits, approve its own address and drain the whole vault in one block. The limits give no protection against owner compromise. | Fixed in V8 design: limits are immutable. |
| V7-2 | Medium | `owner` is `immutable`, so there is no key rotation. A lost owner key strands the funds, because recovery is owner-only. | V8 adds two-step ownership transfer. |
| V7-3 | Medium | Only the owner can cancel a recovery, so the 24h delay does not protect against a stolen owner key. | Addressed in V8 hardening (guardian role). |
| V7-4 | Low | Executor permissions never expire. That is acceptable while the owner is immutable, but a V7 to V8 migration must not carry executor lists over blindly. | Documented. |
| V7-5 | Info | Revoking a recipient keeps its old limits in storage. Harmless, because `approved` gates execution. | No action. |

## Recommendation

Keep V7 as a testnet-only demonstrator. Do not put meaningful value in it: V7-1 means the vault gives no protection
against a stolen owner key. Make V8 (hardened) the candidate for independent audit.
