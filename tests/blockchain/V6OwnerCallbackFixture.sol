pragma solidity ^0.8.24;

interface IAgentGuardPolicyV6 {
    function setLimits(uint256 transactionLimit, uint256 dailyLimit) external;
    function setPaused(bool status) external;
}

contract OwnerCallbackRecipient {
    IAgentGuardPolicyV6 public policy;
    bool public callbackAttempted;
    bool public callbackSucceeded;

    function configure(address policyAddress) external {
        policy = IAgentGuardPolicyV6(policyAddress);
    }

    receive() external payable {
        callbackAttempted = true;

        try policy.setPaused(true) {
            callbackSucceeded = true;
        } catch {
            callbackSucceeded = false;
        }
    }
}
