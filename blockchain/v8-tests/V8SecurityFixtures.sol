// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./AgentGuardVaultV8.sol";

/// @notice Recipient that rejects every payment.
contract RejectingRecipientV8 {
    receive() external payable {
        revert("I reject payments");
    }
}

/// @notice Approved recipient + authorized executor that re-enters execute() on receipt.
contract ReentrantExecutorV8 {
    AgentGuardVaultV8 public vault;
    uint256 public reentryAmount;
    bool public attempted;

    constructor(AgentGuardVaultV8 target) {
        vault = target;
    }

    function attack(uint256 amount, uint256 reentry) external {
        reentryAmount = reentry;
        vault.execute(payable(address(this)), amount);
    }

    receive() external payable {
        if (!attempted) {
            attempted = true;
            vault.execute(payable(address(this)), reentryAmount);
        }
    }
}

/// @notice Recipient that tries privileged calls while receiving funds.
contract PrivilegeEscalationRecipientV8 {
    AgentGuardVaultV8 public vault;

    constructor(AgentGuardVaultV8 target) {
        vault = target;
    }

    receive() external payable {
        // Any of these succeeding would be a critical bug; each must revert.
        vault.setRecipientPolicy(address(this), true, 1 ether, 10 ether);
    }
}

/// @notice Contract owner of a vault, used to test reentrancy during recovery.
contract RecoveryReentrancyOwnerV8 {
    AgentGuardVaultV8 public vault;
    bool public reenter;

    function createVault(uint256 txLimit, uint256 dayLimit) external {
        vault = new AgentGuardVaultV8(address(this), txLimit, dayLimit);
    }

    function startRecovery() external {
        vault.initiateRecovery(payable(address(this)));
    }

    function finishRecovery(bool shouldReenter) external {
        reenter = shouldReenter;
        vault.executeRecovery();
    }

    receive() external payable {
        if (reenter) {
            reenter = false;
            vault.executeRecovery();
        }
    }
}
