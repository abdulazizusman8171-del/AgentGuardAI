# AgentGuardAI V8 security tests

Adversarial test suite for `blockchain/v8/AgentGuardVaultV8.sol` and `AgentGuardFactoryV8.sol`.
It covers every item in `blockchain/v8/SECURITY_SPEC.md` section 10, in a local Ganache chain.
It needs no network access and performs no deployment.

## Run

```powershell
cd blockchain\v8-tests
npm install
npm test
```

Expected result: `ALL 161 V8 SECURITY CHECKS PASSED`, followed by two non-failing review observations.

## Coverage

Constructor validation; factory creation, duplicate prevention and registry consistency; unauthorized access
by strangers and executors; executor epoch invalidation after ownership transfer; ownership nomination,
replacement and cancellation; global and per-recipient transaction and daily limits; UTC daily reset;
policy updates that keep same-day spending; reentrancy through `execute` and `executeRecovery`; recipient
privilege escalation; rejecting recipients and full rollback; refund accounting; emergency pause; recovery
delay, cancellation and failure; deposits during recovery; the interaction between ownership and recovery; and guardian validation, the lock, the replacement delay, the guardian veto and resignation.

## Mutation check (2026-12-12)

Seven deliberate bugs were injected into the vault, one at a time. The suite caught every one: removing the
reentrancy guard, skipping the epoch bump, skipping the recipient approval check, removing the recovery delay,
allowing unpause during recovery, resetting recipient daily spending on every transaction, and accepting
ownership during recovery.

A second mutation round on the guardian (2026-12-12) injected six more bugs: the lock not blocking payments,
replacement taking effect immediately, anyone being able to toggle the lock, the guardian being unable to cancel
recovery, the guardian being unable to veto a replacement, and the lock not blocking a matured recovery. The suite
caught all six.

## Review observations

1. Without a guardian, nobody but the owner can cancel a recovery, so a stolen owner key can take the full balance after 24h.
   Configure a guardian for any vault that holds meaningful value.
2. A stolen owner key can drain up to `dailyLimit` per day until the guardian locks the vault.
   The immutable limits bound this loss.

Passing tests are not an audit. An independent review is still required before any testnet or mainnet use.

## Model-based fuzzing

`npm run fuzz` runs three seeded random sequences of 300 operations each: payments by the owner, executor, guardian
and strangers; deposits; policy and executor changes; pauses; time jumps across days; recoveries; and guardian locks.
After every step it checks the vault against an independent reference model and six invariants (daily limits,
exact per-recipient accounting, balance conservation, every payment's success predicted exactly, no stranger or
guardian payments, nothing moves while the guardian lock is on). Injecting any of three bugs (no global daily limit,
no recipient daily limit, the lock not enforced) makes it fail.
