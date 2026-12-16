const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");

async function main() {
    const root = path.resolve(__dirname, "../..");
    const deployment = JSON.parse(
        fs.readFileSync(path.join(root, "v7-testnet-deployment.json"), "utf8")
    );
    const abi = JSON.parse(
        fs.readFileSync(path.join(root, "AgentGuardVaultV7.abi.json"), "utf8")
    );

    const rpcUrl =
        process.env.BNB_TESTNET_RPC ||
        "https://data-seed-prebsc-1-s1.binance.org:8545";

    const provider = new ethers.JsonRpcProvider(rpcUrl);
    const network = await provider.getNetwork();

    if (network.chainId !== 97n) {
        throw new Error(`Wrong chain: ${network.chainId}`);
    }

    const vaultAddress = deployment.vaultAddress;
    const expectedOwner = deployment.vaultOwner;

    const vault = new ethers.Contract(vaultAddress, abi, provider);

    const owner = await vault.owner();
    const paused = await vault.paused();
    const recoveryReadyAt = await vault.recoveryReadyAt();
    const balance = await provider.getBalance(vaultAddress);

    console.log("\n=== AGENTGUARDAI V7 READ-ONLY TEST ===");
    console.log("Network: BNB Smart Chain Testnet");
    console.log("Chain ID:", network.chainId.toString());
    console.log("Vault:", vaultAddress);
    console.log("Owner:", owner);
    console.log("Owner matches deployment:", 
        owner.toLowerCase() === expectedOwner.toLowerCase());
    console.log("Paused:", paused);
    console.log("Recovery pending:", recoveryReadyAt !== 0n);
    console.log("Vault balance:", ethers.formatEther(balance), "BNB");

    if (owner.toLowerCase() !== expectedOwner.toLowerCase()) {
        throw new Error("Vault owner does not match deployment record.");
    }

    if (paused) throw new Error("Vault is paused; stopping simulation.");
    if (recoveryReadyAt !== 0n) {
        throw new Error("Recovery is pending; stopping simulation.");
    }

    // Deliberately selected test recipient; no funds will be sent.
    const recipient = "0x000000000000000000000000000000000000dEaD";
    const amount = 1n;

    if (recipient.toLowerCase() === vaultAddress.toLowerCase()) {
        throw new Error("Test recipient cannot be the vault itself.");
    }

    const policy = await vault.recipientPolicies(recipient);
    console.log("\nTest recipient:", recipient);
    console.log("Recipient approved:", policy.approved);

    if (policy.approved) {
        throw new Error("Selected test recipient is approved. No simulation performed.");
    }

    console.log("\nSimulating execute() as the recorded vault owner...");

    try {
        await vault.execute.staticCall(
            recipient,
            amount,
            { from: owner }
        );

        console.log("UNEXPECTED: simulation did not revert.");
        process.exitCode = 1;
    } catch (error) {
        const message = [
            error.shortMessage,
            error.reason,
            error.message
        ].filter(Boolean).join(" | ");

        console.log("\nSimulation reverted as expected.");
        console.log("Revert details:", message);

        if (message.includes("Recipient not approved")) {
            console.log("\nRESULT: PASS");
            console.log("Confirmed: V7 rejects the unapproved recipient.");
        } else {
            console.log("\nRESULT: REVERTED FOR A DIFFERENT REASON");
            console.log("We must investigate before proceeding.");
            process.exitCode = 1;
        }
    }

    console.log("\nNo transaction was signed or broadcast.");
}

main().catch(error => {
    console.error("\nSIMULATION ERROR:", error.shortMessage || error.message);
    process.exitCode = 1;
});
