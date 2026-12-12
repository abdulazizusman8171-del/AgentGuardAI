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

Expected result: `ALL 121 V8 SECURITY CHECKS PASSED`, followed by three non-failing review observations.

## Coverage

Constructor validation; factory creation, duplicate prevention and registry consistency; unauthorized access
by strangers and executors; executor epoch invalidation after ownership transfer; ownership nomination,
replacement and cancellation; global and per-recipient transaction and daily limits; UTC daily reset;
policy updates that keep same-day spending; reentrancy through `execute` and `executeRecovery`; recipient
privilege escalation; rejecting recipients and full rollback; refund accounting; emergency pause; recovery
delay, cancellation and failure; deposits during recovery; and the interaction between ownership and recovery.

## Mutation check (2026-12-12)

Seven deliberate bugs were injected into the vault, one at a time. The suite caught every one: removing the
reentrancy guard, skipping the epoch bump, skipping the recipient approval check, removing the recovery delay,
allowing unpause during recovery, resetting recipient daily spending on every transaction, and accepting
ownership during recovery.

## Review observations

1. `LimitsUpdated` is declared but never emitted, because the limits are immutable.
2. Only the owner can cancel a recovery, so the 24h delay does not protect against a stolen owner key.
   A guardian or co-signer role that can cancel recovery would fix this.
3. A stolen owner key can drain up to `dailyLimit` per day to an address the attacker approves.
   The immutable limits are the last line of defence here.

Passing tests are not an audit. An independent review is still required before any testnet or mainnet use.
