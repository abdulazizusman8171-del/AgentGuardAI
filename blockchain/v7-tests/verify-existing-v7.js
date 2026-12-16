const { ethers } = require("ethers");

async function main() {
    const rpc = process.env.BNB_TESTNET_RPC ||
        "https://data-seed-prebsc-1-s1.binance.org:8545";

    const provider = new ethers.JsonRpcProvider(rpc);

    const factoryAddress = "0xE570FC4c90224DEd39360539d1b334bAffC9448C";
    const vaultAddress = "0x1f6bd4D8651e9439a69C400DE6314367eaF97c57";
    const expectedOwner = "0x5c29eF39a552AD27a841925302072503386539E8";

    const network = await provider.getNetwork();

    if (network.chainId !== 97n) {
        throw new Error(`Wrong network: ${network.chainId}`);
    }

    const factoryCode = await provider.getCode(factoryAddress);
    const vaultCode = await provider.getCode(vaultAddress);

    const factoryAbi = [
        "function vaultOf(address) view returns (address)",
        "function hasVault(address) view returns (bool)"
    ];

    const vaultAbi = [
        "function owner() view returns (address)",
        "function maxTransactionValue() view returns (uint256)",
        "function dailySpendingLimit() view returns (uint256)",
        "function paused() view returns (bool)",
        "function recoveryReadyAt() view returns (uint256)",
        "function pendingRecoveryRecipient() view returns (address)",
        "function getBalance() view returns (uint256)",
        "function authorizedExecutors(address) view returns (bool)"
    ];

    const factory = new ethers.Contract(
        factoryAddress, factoryAbi, provider
    );

    const vault = new ethers.Contract(
        vaultAddress, vaultAbi, provider
    );

    const registeredVault = await factory.vaultOf(expectedOwner);
    const registered = await factory.hasVault(expectedOwner);

    const owner = await vault.owner();
    const txLimit = await vault.maxTransactionValue();
    const dailyLimit = await vault.dailySpendingLimit();
    const paused = await vault.paused();
    const recoveryReadyAt = await vault.recoveryReadyAt();
    const recoveryRecipient = await vault.pendingRecoveryRecipient();
    const balance = await vault.getBalance();

    const results = {
        network: network.name,
        chainId: network.chainId.toString(),
        factoryHasCode: factoryCode !== "0x",
        vaultHasCode: vaultCode !== "0x",
        factoryAddress,
        vaultAddress,
        expectedOwner,
        registered,
        registeredVault,
        owner,
        ownerMatches: owner.toLowerCase() === expectedOwner.toLowerCase(),
        factoryRegistrationMatches:
            registeredVault.toLowerCase() === vaultAddress.toLowerCase(),
        transactionLimitBNB: ethers.formatEther(txLimit),
        dailyLimitBNB: ethers.formatEther(dailyLimit),
        paused,
        recoveryReadyAt: recoveryReadyAt.toString(),
        recoveryRecipient,
        balanceBNB: ethers.formatEther(balance)
    };

    console.log(JSON.stringify(results, null, 2));
}

main().catch(error => {
    console.error("READ-ONLY VERIFICATION FAILED:", error.message);
    process.exit(1);
});
