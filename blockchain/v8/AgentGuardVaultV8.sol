// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title AgentGuardVaultV8
/// @notice Non-custodial native-currency vault with owner/executor controls.
contract AgentGuardVaultV8 {
    uint256 public constant RECOVERY_DELAY = 24 hours;

    address public owner;
    address public pendingOwner;

    uint256 public immutable transactionLimit;
    uint256 public immutable dailyLimit;

    uint256 public currentDay;
    uint256 public dailySpent;
    uint256 public transactionCount;

    bool public paused;
    bool private _entered;

    uint256 public authorizationEpoch;
    mapping(address => uint256) private _executorEpoch;

    struct RecipientPolicy {
        bool approved;
        uint256 transactionLimit;
        uint256 dailyLimit;
        uint256 spentDay;
        uint256 dailySpent;
    }

    mapping(address => RecipientPolicy) public recipientPolicies;

    uint256 public recoveryReadyAt;
    address public pendingRecoveryRecipient;

    event Deposit(address indexed sender, uint256 amount);
    event OwnershipTransferStarted(address indexed currentOwner, address indexed nominee);
    event OwnershipTransferReplaced(address indexed previousNominee, address indexed newNominee);
    event OwnershipTransferCancelled(address indexed nominee);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event AuthorizationEpochAdvanced(uint256 indexed newEpoch);
    event ExecutorUpdated(address indexed executor, bool authorized, uint256 indexed epoch);
    event RecipientPolicyUpdated(
        address indexed recipient,
        bool approved,
        uint256 transactionLimit,
        uint256 dailyLimit
    );
    event LimitsUpdated(uint256 transactionLimit, uint256 dailyLimit);
    event PauseUpdated(bool paused);
    event PaymentExecuted(
        address indexed executor,
        address indexed recipient,
        uint256 amount,
        uint256 transactionNumber
    );
    event RecoveryStarted(address indexed recipient, uint256 readyAt);
    event RecoveryCancelled(address indexed recipient);
    event RecoveryExecuted(address indexed recipient, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }

    modifier onlyExecutor() {
        require(
            msg.sender == owner || _executorEpoch[msg.sender] == authorizationEpoch,
            "Not authorized executor"
        );
        _;
    }

    modifier whenNotPaused() {
        require(!paused, "Vault paused");
        require(recoveryReadyAt == 0, "Recovery pending");
        _;
    }

    modifier nonReentrant() {
        require(!_entered, "Reentrant call");
        _entered = true;
        _;
        _entered = false;
    }

    constructor(
        address initialOwner,
        uint256 initialTransactionLimit,
        uint256 initialDailyLimit
    ) {
        require(initialOwner != address(0), "Zero owner");
        require(initialTransactionLimit > 0, "Zero transaction limit");
        require(initialDailyLimit >= initialTransactionLimit, "Daily limit too low");

        owner = initialOwner;
        transactionLimit = initialTransactionLimit;
        dailyLimit = initialDailyLimit;
        authorizationEpoch = 1;
        currentDay = block.timestamp / 1 days;
    }

    receive() external payable {
        emit Deposit(msg.sender, msg.value);
    }

    fallback() external payable {
        revert("Calldata not supported");
    }

    function isAuthorizedExecutor(address account) external view returns (bool) {
        return account == owner || _executorEpoch[account] == authorizationEpoch;
    }

    function setExecutor(address executor, bool authorized) external onlyOwner {
        require(executor != address(0), "Zero executor");
        require(executor != owner || authorized, "Cannot revoke owner");
        if (authorized) {
            _executorEpoch[executor] = authorizationEpoch;
        } else {
            _executorEpoch[executor] = 0;
        }
        emit ExecutorUpdated(executor, authorized, authorizationEpoch);
    }

    function setRecipientPolicy(
        address recipient,
        bool approved,
        uint256 recipientTransactionLimit,
        uint256 recipientDailyLimit
    ) external onlyOwner {
        require(recipient != address(0), "Zero recipient");
        require(recipient != address(this), "Vault cannot be recipient");

        if (approved) {
            require(recipientTransactionLimit > 0, "Zero recipient transaction limit");
            require(
                recipientDailyLimit >= recipientTransactionLimit,
                "Recipient daily limit too low"
            );
        }

        RecipientPolicy storage policy = recipientPolicies[recipient];
        policy.approved = approved;
        policy.transactionLimit = recipientTransactionLimit;
        policy.dailyLimit = recipientDailyLimit;

        emit RecipientPolicyUpdated(
            recipient,
            approved,
            recipientTransactionLimit,
            recipientDailyLimit
        );
    }

    function execute(address payable recipient, uint256 amount)
        external
        onlyExecutor
        whenNotPaused
        nonReentrant
    {
        require(recipient != address(0), "Zero recipient");
        require(recipient != address(this), "Vault cannot pay itself");
        require(amount > 0, "Zero amount");
        require(amount <= transactionLimit, "Transaction limit exceeded");

        RecipientPolicy storage policy = recipientPolicies[recipient];
        require(policy.approved, "Recipient not approved");
        require(amount <= policy.transactionLimit, "Recipient transaction limit exceeded");
        require(address(this).balance >= amount, "Insufficient balance");

        uint256 today = block.timestamp / 1 days;
        if (currentDay != today) {
            currentDay = today;
            dailySpent = 0;
        }
        if (policy.spentDay != today) {
            policy.spentDay = today;
            policy.dailySpent = 0;
        }

        require(dailySpent + amount <= dailyLimit, "Global daily limit exceeded");
        require(
            policy.dailySpent + amount <= policy.dailyLimit,
            "Recipient daily limit exceeded"
        );

        // Effects precede the external call; a failed call reverts all accounting.
        dailySpent += amount;
        policy.dailySpent += amount;
        transactionCount += 1;

        (bool success, ) = recipient.call{value: amount}("");
        require(success, "Payment failed");

        emit PaymentExecuted(msg.sender, recipient, amount, transactionCount);
    }

    function setPaused(bool shouldPause) external onlyOwner {
        require(recoveryReadyAt == 0 || shouldPause, "Recovery pending");
        paused = shouldPause;
        emit PauseUpdated(shouldPause);
    }

    function transferOwnership(address nominee) external onlyOwner {
        require(recoveryReadyAt == 0, "Recovery pending");
        require(nominee != address(0), "Zero nominee");
        require(nominee != owner, "Already owner");

        address previousNominee = pendingOwner;
        pendingOwner = nominee;

        if (previousNominee != address(0)) {
            emit OwnershipTransferReplaced(previousNominee, nominee);
        }
        emit OwnershipTransferStarted(owner, nominee);
    }

    function acceptOwnership() external {
        require(recoveryReadyAt == 0, "Recovery pending");
        require(msg.sender == pendingOwner, "Not nominated");

        address previousOwner = owner;
        owner = msg.sender;
        pendingOwner = address(0);

        authorizationEpoch += 1;

        emit OwnershipTransferred(previousOwner, msg.sender);
        emit AuthorizationEpochAdvanced(authorizationEpoch);
    }

    function cancelOwnershipTransfer() external onlyOwner {
        address nominee = pendingOwner;
        require(nominee != address(0), "No pending transfer");
        pendingOwner = address(0);
        emit OwnershipTransferCancelled(nominee);
    }

    function initiateRecovery(address payable recipient) external onlyOwner {
        require(recoveryReadyAt == 0, "Recovery already pending");
        require(recipient != address(0), "Zero recovery recipient");
        require(recipient != address(this), "Vault cannot recover to itself");

        uint256 readyAt = block.timestamp + RECOVERY_DELAY;
        pendingRecoveryRecipient = recipient;
        recoveryReadyAt = readyAt;
        paused = true;

        emit PauseUpdated(true);
        emit RecoveryStarted(recipient, readyAt);
    }

    function cancelRecovery() external onlyOwner {
        address recipient = pendingRecoveryRecipient;
        require(recoveryReadyAt != 0, "No pending recovery");

        pendingRecoveryRecipient = address(0);
        recoveryReadyAt = 0;

        // Intentionally remain paused; owner must explicitly unpause.
        emit RecoveryCancelled(recipient);
    }

    function executeRecovery() external onlyOwner nonReentrant {
        uint256 readyAt = recoveryReadyAt;
        require(readyAt != 0, "No pending recovery");
        require(block.timestamp >= readyAt, "Recovery delay active");

        address payable recipient = payable(pendingRecoveryRecipient);
        uint256 amount = address(this).balance;

        // State is cleared before the external call. A failed call reverts it.
        pendingRecoveryRecipient = address(0);
        recoveryReadyAt = 0;

        (bool success, ) = recipient.call{value: amount}("");
        require(success, "Recovery transfer failed");

        emit RecoveryExecuted(recipient, amount);
    }

    function getCurrentDaySpending() external view returns (uint256) {
        return currentDay == block.timestamp / 1 days ? dailySpent : 0;
    }

    function getRecipientDailySpending(address recipient) external view returns (uint256) {
        RecipientPolicy storage policy = recipientPolicies[recipient];
        return policy.spentDay == block.timestamp / 1 days ? policy.dailySpent : 0;
    }

    function getBalance() external view returns (uint256) {
        return address(this).balance;
    }
}
