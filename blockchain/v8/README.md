# AgentGuardAI V8 — Contract Draft (hardened 2026-12-12)

- `AgentGuardVaultV8.sol`
- `AgentGuardFactoryV8.sol`

Status: internally tested (`../v8-tests`, 161 checks, mutation-tested) but **not audited**.
Not approved for mainnet deployment. Testnet deployment only after the guardian design is reviewed.

Changes since the first draft:
- Added an optional guardian (co-signer) that can cancel recovery and lock the vault against a stolen owner key.
  A guardian can never move funds. See SECURITY_SPEC.md section 10.
- Removed the unused `LimitsUpdated` event (limits are immutable).

Compile with Solidity 0.8.24 or a compatible later 0.8.x compiler.
