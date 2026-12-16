interface IAgentGuardV6 {
    function execute(
        address payable recipient,
        uint256 amount,
        bytes calldata data
    ) external;
}

contract ReentrantRecipient {
    address public target;
    uint256 public reentryAmount;
    bool public reentryBlocked;

    function configure(address targetAddress, uint256 amount) external {
        target = targetAddress;
        reentryAmount = amount;
    }

    receive() external payable {
        (bool success, ) = target.call(
            abi.encodeWithSelector(
                IAgentGuardV6.execute.selector,
                payable(address(this)),
                reentryAmount,
                bytes("")
            )
        );

        reentryBlocked = !success;
    }
}

contract RejectingRecipient {
    receive() external payable {
        revert("Payment rejected intentionally");
    }
}
