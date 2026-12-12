// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./AgentGuardVaultV8.sol";

/// @title AgentGuardFactoryV8
/// @notice Creates one independently controlled vault per original creator.
contract AgentGuardFactoryV8 {
    mapping(address => address) public vaultOf;
    mapping(address => address) public vaultCreator;
    mapping(address => bool) public isVault;

    event VaultCreated(
        address indexed creator,
        address indexed vault,
        uint256 transactionLimit,
        uint256 dailyLimit
    );

    function createVault(uint256 transactionLimit, uint256 dailyLimit)
        external
        returns (address vaultAddress)
    {
        require(vaultOf[msg.sender] == address(0), "Vault already exists");

        AgentGuardVaultV8 vault = new AgentGuardVaultV8(
            msg.sender,
            transactionLimit,
            dailyLimit
        );

        vaultAddress = address(vault);
        vaultOf[msg.sender] = vaultAddress;
        vaultCreator[vaultAddress] = msg.sender;
        isVault[vaultAddress] = true;

        emit VaultCreated(msg.sender, vaultAddress, transactionLimit, dailyLimit);
    }

    function getVault(address creator) external view returns (address) {
        return vaultOf[creator];
    }

    function hasVault(address creator) external view returns (bool) {
        return vaultOf[creator] != address(0);
    }
}
