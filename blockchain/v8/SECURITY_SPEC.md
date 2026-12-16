# AgentGuardAI V8 Security Specification

## 1. Compiler and deployment

- Solidity compiler: ^0.8.24
- Initial target: BNB Chain EVM
- Initial testing: local Ganache
- Later testing: BNB Chain Testnet
- No mainnet deployment before security review.

## 2. Ownership

- Constructor rejects the zero owner.
- Initial owner is authorized to execute.
- Ownership transfer requires a nonzero nominee.
- Current owner cannot nominate itself.
- Nominee must call acceptOwnership.
- Current owner may cancel a pending transfer.
- A new nomination may replace an existing nomination.
- Ownership transfer is prohibited while recovery is pending.
- Ownership acceptance is prohibited while recovery is pending.
- Successful ownership transfer increments authorization epoch.
- New owner is authorized automatically.

## 3. Executor authorization

- Only current owner may manage executors.
- Zero address cannot be an executor.
- Current owner cannot revoke its own execution authority.
- Authorization is valid only in the current epoch.
- Old executor permissions become invalid after ownership transfer.
- No external iteration over executor lists is required.

## 4. Transaction policy

- Recipient cannot be zero address.
- Recipient cannot be the vault itself.
- Amount must be greater than zero.
- Recipient must be approved.
- Global transaction limit must be respected.
- Recipient transaction limit must be respected.
- Global daily spending limit must be respected.
- Recipient daily spending limit must be respected.
- Vault must have sufficient balance.
- Arbitrary calldata is not supported.

## 5. Accounting

- Daily accounting uses UTC day boundaries based on block.timestamp.
- Global and recipient spending reset logically on a new day.
- Transaction count remains cumulative.
- Policy updates must not erase same-day spending history.
- Failed payments must revert accounting changes.
- Refunds do not reverse historical spending.

## 6. Reentrancy

- External payment and recovery operations use a reentrancy guard.
- Accounting updates happen before external payment calls.
- Failed external calls revert the full operation.
- Callback-based adversarial tests are required.

## 7. Pause

- Only owner can pause or unpause.
- Normal execution is blocked while paused.
- Recovery initiation pauses execution.
- Recovery cannot be unpaused while pending.
- Cancelling recovery does not automatically unpause the vault.

## 8. Recovery

- Recovery delay is 24 hours.
- Only owner can initiate, cancel or execute recovery.
- Zero address and the vault itself are invalid recovery recipients.
- Only one recovery may be pending.
- Recovery blocks normal execution.
- Ownership transfer is blocked during recovery.
- Recovery execution transfers the balance available at execution.
- Failed recovery must preserve funds and pending recovery state.
- Deposits remain accepted during pending recovery.
- Factory and API have no privileged recovery capability.

## 9. Factory

- One vault per original creator address.
- Duplicate creation must revert.
- Vault owner must equal the creator at deployment.
- Factory records the deployed vault.
- Factory cannot withdraw vault funds.
- Creator registration does not change after ownership transfer.

## 10. Guardian (optional co-signer) — added 2026-12-12

- The guardian is optional; a vault without one behaves exactly as before.
- The owner sets the first guardian immediately.
- Replacing an existing guardian takes RECOVERY_DELAY (24 hours), and the current guardian can cancel the change.
- The guardian cannot be the zero address, the owner, the vault, the pending owner or a nominated owner.
- The guardian can cancel a pending recovery.
- The guardian can set a lock that blocks payments, starting or executing recovery, ownership transfer,
  ownership acceptance and guardian replacement. Only the guardian can release it.
- The guardian can never execute payments, change policies, start or execute recovery, or receive funds through any privileged path.
- The guardian can resign, but only while the lock is released.
- Deposits are accepted while the lock is active.

## 11. Required tests

- Constructor validation.
- Factory creation and duplicate prevention.
- Ownership transfer and cancellation.
- Executor authorization and epoch invalidation.
- Unauthorized access attempts.
- Global and recipient spending limits.
- Daily reset.
- Policy update accounting preservation.
- Reentrancy attacks.
- Rejecting recipient and rollback.
- Refund accounting.
- Emergency pause.
- Recovery timing and cancellation.
- Recovery failure and balance preservation.
- Deposits during pending recovery.
- Ownership/recovery interaction.
- Factory registry consistency.
- Guardian validation, powers, lock, replacement delay, veto and resignation.