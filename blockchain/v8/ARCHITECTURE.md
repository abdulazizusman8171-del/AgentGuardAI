# AgentGuardAI V8 Architecture

## Objective

Build a unified, non-custodial security vault that combines
the strongest security concepts from V6 and V7.

## Components

1. AgentGuardFactoryV8
   - Creates individual vaults.
   - Prevents duplicate creation by the same creator.
   - Records creator-to-vault registration.
   - Exposes vault lookup functions.

2. AgentGuardVaultV8
   - Holds native blockchain currency.
   - Enforces transaction policies.
   - Manages ownership.
   - Manages executor authorization.
   - Enforces spending limits.
   - Provides emergency pause and delayed recovery.

3. AgentGuardAI API
   - Performs off-chain transaction risk analysis.
   - Supplies risk intelligence.
   - Does not have privileged withdrawal authority.

4. Approval Manager
   - Supports human approval workflows.
   - Does not bypass on-chain vault restrictions.

## Authority model

The current vault owner controls vault administration.

Authorized executors can execute permitted payments.

The factory cannot withdraw vault funds or override vault policies.

The AgentGuardAI API cannot withdraw vault funds or override
on-chain authorization.

## Factory registration semantics

The factory records the original creator address permanently.

Ownership transfer changes the vault owner but does not change
the original creator-to-vault registry entry.

A new owner may create a separate vault as a creator.

## Execution model

Only native-currency payments are supported initially.

Arbitrary contract calls and arbitrary calldata are disabled.

The vault validates authorization, pause state, recipient policy,
transaction limits, daily limits and available balance.

Spending is recorded before the external payment call.

A failed payment reverts the complete transaction and accounting.

## Recovery model

Recovery is initiated by the current owner.

Recovery has a 24-hour delay.

Initiating recovery pauses normal execution immediately.

Recovery transfers the vault balance available at execution time.

Deposits remain possible while recovery is pending.

Recovery cancellation clears the pending recipient and timer.

The vault remains paused after cancellation until explicitly unpaused.

The factory and AgentGuardAI API have no recovery override.

## Compatibility

V6 and V7 contracts remain unchanged.

V8 is deployed and tested independently.

Existing V7 vaults are not automatically migrated.