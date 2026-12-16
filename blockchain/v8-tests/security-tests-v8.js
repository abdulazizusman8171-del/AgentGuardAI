// AgentGuardAI V8 adversarial security test suite.
// Covers every item in blockchain/v8/SECURITY_SPEC.md section 10.
// Run: npm install && npm test   (local Ganache, no network access, no deployment)

const fs = require("fs");
const path = require("path");
const solc = require("solc");
const ganache = require("ganache");
const { ethers } = require("ethers");

const V8_DIR = path.join(__dirname, "..", "v8");
const DAY = 24 * 60 * 60;

function compile() {
    const read = (p) => fs.readFileSync(p, "utf8");
    const input = {
        language: "Solidity",
        sources: {
            "AgentGuardVaultV8.sol": { content: read(path.join(V8_DIR, "AgentGuardVaultV8.sol")) },
            "AgentGuardFactoryV8.sol": { content: read(path.join(V8_DIR, "AgentGuardFactoryV8.sol")) },
            "V8SecurityFixtures.sol": { content: read(path.join(__dirname, "V8SecurityFixtures.sol")) }
        },
        settings: {
            optimizer: { enabled: true, runs: 200 },
            evmVersion: "paris",
            outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } }
        }
    };
    const output = JSON.parse(solc.compile(JSON.stringify(input)));
    const errors = (output.errors || []).filter((e) => e.severity === "error");
    if (errors.length) throw new Error(errors.map((e) => e.formattedMessage).join("\n"));
    const warnings = (output.errors || []).filter((e) => e.severity === "warning");
    return { output, warnings };
}

async function main() {
    const { output, warnings } = compile();
    const artifact = (file, name) => output.contracts[file][name];

    const chain = ganache.provider({
        logging: { quiet: true },
        chain: { hardfork: "shanghai", vmErrorsOnRPCResponse: true },
        wallet: { totalAccounts: 8, defaultBalance: 1000 }
    });
    // cacheTimeout -1 disables ethers' 250ms read cache so balance checks see the latest state.
    const provider = new ethers.BrowserProvider(chain, undefined, { cacheTimeout: -1 });
    const signers = [];
    for (let i = 0; i < 8; i++) signers.push(await provider.getSigner(i));
    const [owner, executor, recipientA, recipientB, nominee, attacker, creator2, stranger] = signers;
    const addr = async (s) => s.getAddress();

    const E = (n) => ethers.parseEther(String(n));
    let passed = 0;
    const findings = [];

    function check(name, condition) {
        if (!condition) throw new Error("FAILED: " + name);
        passed++;
        console.log("PASS:", name);
    }

    async function expectRevert(name, action, expectedReason) {
        try {
            const tx = await action();
            if (tx && tx.wait) await tx.wait();
        } catch (error) {
            let message = [error.reason, error.shortMessage, error.message].filter(Boolean).join(" ");
            // Ganache sometimes omits revert data on estimateGas/sendTransaction.
            // Replay the same call with eth_call to recover the exact revert reason.
            if (expectedReason && !message.includes(expectedReason) && error.transaction && error.transaction.to) {
                try {
                    await provider.call(error.transaction);
                } catch (replayError) {
                    message += " " + [replayError.reason, replayError.shortMessage, replayError.message].filter(Boolean).join(" ");
                }
            }
            if (expectedReason && !message.includes(expectedReason)) {
                throw new Error(`FAILED: ${name} - expected "${expectedReason}", got: ${message.slice(0, 300)}`);
            }
            passed++;
            console.log("PASS:", name);
            return;
        }
        throw new Error("FAILED: " + name + " - call did not revert");
    }

    async function deploy(file, name, signer, ...args) {
        const a = artifact(file, name);
        const factory = new ethers.ContractFactory(a.abi, a.evm.bytecode.object, signer);
        const c = await factory.deploy(...args);
        await c.waitForDeployment();
        return c;
    }

    const vaultAbi = artifact("AgentGuardVaultV8.sol", "AgentGuardVaultV8").abi;
    const attach = (address, signer) => new ethers.Contract(address, vaultAbi, signer);

    async function increaseTime(seconds) {
        await provider.send("evm_increaseTime", [seconds]);
        await provider.send("evm_mine", []);
    }
    async function now() {
        return Number((await provider.getBlock("latest")).timestamp);
    }
    async function fund(vault, amount, from = owner) {
        await (await from.sendTransaction({ to: await vault.getAddress(), value: amount })).wait();
    }

    // Fresh vault helper: tx limit 1 BNB, daily 3 BNB, funded with 10 BNB.
    async function freshVault(txLimit = E(1), dayLimit = E(3), funding = E(10)) {
        const v = await deploy("AgentGuardVaultV8.sol", "AgentGuardVaultV8", owner, await addr(owner), txLimit, dayLimit);
        if (funding > 0n) await fund(v, funding);
        return v;
    }

    console.log(`Compiled with solc ${solc.version()} (${warnings.length} warnings)\n`);

    // ---------------------------------------------------------------
    console.log("== 1. Constructor validation ==");
    const VaultArt = artifact("AgentGuardVaultV8.sol", "AgentGuardVaultV8");
    const VaultFactory = new ethers.ContractFactory(VaultArt.abi, VaultArt.evm.bytecode.object, owner);
    // Simulate deployment with eth_call so Ganache returns the constructor revert reason.
    const simulateDeploy = async (...args) => {
        const tx = await VaultFactory.getDeployTransaction(...args);
        return provider.call({ ...tx, from: await addr(owner) });
    };
    await expectRevert("constructor rejects zero owner", () => simulateDeploy(ethers.ZeroAddress, E(1), E(3)), "Zero owner");
    await expectRevert("constructor rejects zero transaction limit", async () => simulateDeploy(await addr(owner), 0, E(3)), "Zero transaction limit");
    await expectRevert("constructor rejects daily < transaction limit", async () => simulateDeploy(await addr(owner), E(2), E(1)), "Daily limit too low");
    let vault = await freshVault();
    check("owner set", (await vault.owner()) === (await addr(owner)));
    check("authorization epoch starts at 1", (await vault.authorizationEpoch()) === 1n);
    check("owner is an authorized executor", await vault.isAuthorizedExecutor(addr(owner)));
    check("vault starts unpaused", (await vault.paused()) === false);
    await expectRevert("fallback with calldata rejected", async () => provider.call({ from: await addr(owner), to: await vault.getAddress(), data: "0x12345678", value: 1 }), "Calldata not supported");

    // ---------------------------------------------------------------
    console.log("\n== 2. Factory creation and duplicate prevention ==");
    const factory = await deploy("AgentGuardFactoryV8.sol", "AgentGuardFactoryV8", owner);
    await (await factory.connect(creator2).createVault(E(1), E(2))).wait();
    const createdAddr = await factory.vaultOf(addr(creator2));
    check("factory records creator -> vault", createdAddr !== ethers.ZeroAddress);
    check("factory records vault -> creator", (await factory.vaultCreator(createdAddr)) === (await addr(creator2)));
    check("factory marks isVault", await factory.isVault(createdAddr));
    check("hasVault true for creator", await factory.hasVault(addr(creator2)));
    const created = attach(createdAddr, creator2);
    check("vault owner equals creator, not factory", (await created.owner()) === (await addr(creator2)));
    await expectRevert("duplicate creation reverts", () => factory.connect(creator2).createVault(E(1), E(2)), "Vault already exists");
    await expectRevert("factory propagates constructor validation", () => factory.connect(stranger).createVault(0, E(2)), "Zero transaction limit");
    check("factory has no privileged access (cannot execute)", !(await created.isAuthorizedExecutor(factory.getAddress())));

    // ---------------------------------------------------------------
    console.log("\n== 3. Unauthorized access attempts ==");
    vault = await freshVault();
    const vA = vault.connect(attacker);
    await (await vault.setRecipientPolicy(addr(recipientA), true, E(1), E(3))).wait();
    await expectRevert("stranger cannot execute", () => vA.execute(addr(recipientA), E(0.1)), "Not authorized executor");
    await expectRevert("stranger cannot set executor", () => vA.setExecutor(addr(attacker), true), "Not owner");
    await expectRevert("stranger cannot set recipient policy", () => vA.setRecipientPolicy(addr(attacker), true, E(1), E(1)), "Not owner");
    await expectRevert("stranger cannot pause", () => vA.setPaused(true), "Not owner");
    await expectRevert("stranger cannot transfer ownership", () => vA.transferOwnership(addr(attacker)), "Not owner");
    await expectRevert("stranger cannot accept ownership", () => vA.acceptOwnership(), "Not nominated");
    await expectRevert("stranger cannot initiate recovery", () => vA.initiateRecovery(addr(attacker)), "Not owner");
    await expectRevert("stranger cannot cancel recovery", () => vA.cancelRecovery(), "Not owner");
    await expectRevert("stranger cannot execute recovery", () => vA.executeRecovery(), "Not owner");
    await (await vault.setExecutor(addr(executor), true)).wait();
    const vE = vault.connect(executor);
    await expectRevert("executor cannot change policy", () => vE.setRecipientPolicy(addr(executor), true, E(1), E(1)), "Not owner");
    await expectRevert("executor cannot add executors", () => vE.setExecutor(addr(attacker), true), "Not owner");
    await expectRevert("executor cannot start recovery", () => vE.initiateRecovery(addr(executor)), "Not owner");
    await expectRevert("executor cannot unpause", () => vE.setPaused(false), "Not owner");

    // ---------------------------------------------------------------
    console.log("\n== 4. Executor authorization and epoch invalidation ==");
    await expectRevert("zero executor rejected", () => vault.setExecutor(ethers.ZeroAddress, true), "Zero executor");
    await expectRevert("owner cannot revoke own execution", () => vault.setExecutor(addr(owner), false), "Cannot revoke owner");
    check("executor authorized", await vault.isAuthorizedExecutor(addr(executor)));
    const balA0 = await provider.getBalance(addr(recipientA));
    await (await vE.execute(addr(recipientA), E(0.5))).wait();
    check("executor can pay approved recipient", (await provider.getBalance(addr(recipientA))) - balA0 === E(0.5));
    await (await vault.setExecutor(addr(executor), false)).wait();
    await expectRevert("revoked executor cannot execute", () => vE.execute(addr(recipientA), E(0.1)), "Not authorized executor");
    await (await vault.setExecutor(addr(executor), true)).wait();
    await (await vault.transferOwnership(addr(nominee))).wait();
    await (await vault.connect(nominee).acceptOwnership()).wait();
    check("epoch advanced after ownership transfer", (await vault.authorizationEpoch()) === 2n);
    check("old executor invalid after transfer", !(await vault.isAuthorizedExecutor(addr(executor))));
    await expectRevert("old executor execution blocked after transfer", () => vE.execute(addr(recipientA), E(0.1)), "Not authorized executor");
    check("previous owner no longer executor", !(await vault.isAuthorizedExecutor(addr(owner))));
    await expectRevert("previous owner execution blocked", () => vault.connect(owner).execute(addr(recipientA), E(0.1)), "Not authorized executor");
    check("new owner is executor", await vault.isAuthorizedExecutor(addr(nominee)));

    // ---------------------------------------------------------------
    console.log("\n== 5. Ownership transfer, replacement and cancellation ==");
    vault = await freshVault();
    await expectRevert("zero nominee rejected", () => vault.transferOwnership(ethers.ZeroAddress), "Zero nominee");
    await expectRevert("self nomination rejected", () => vault.transferOwnership(addr(owner)), "Already owner");
    await expectRevert("cancel with no pending transfer reverts", () => vault.cancelOwnershipTransfer(), "No pending transfer");
    await (await vault.transferOwnership(addr(nominee))).wait();
    await (await vault.transferOwnership(addr(stranger))).wait();
    check("new nomination replaces old", (await vault.pendingOwner()) === (await addr(stranger)));
    await expectRevert("replaced nominee cannot accept", () => vault.connect(nominee).acceptOwnership(), "Not nominated");
    await (await vault.cancelOwnershipTransfer()).wait();
    check("pending owner cleared on cancel", (await vault.pendingOwner()) === ethers.ZeroAddress);
    await expectRevert("cancelled nominee cannot accept", () => vault.connect(stranger).acceptOwnership(), "Not nominated");
    check("owner unchanged after cancel", (await vault.owner()) === (await addr(owner)));

    // ---------------------------------------------------------------
    console.log("\n== 6. Transaction policy and limits ==");
    vault = await freshVault(E(1), E(3));
    await expectRevert("zero recipient policy rejected", () => vault.setRecipientPolicy(ethers.ZeroAddress, true, E(1), E(1)), "Zero recipient");
    await expectRevert("vault as recipient policy rejected", () => vault.setRecipientPolicy(vault.getAddress(), true, E(1), E(1)), "Vault cannot be recipient");
    await expectRevert("approved policy needs nonzero tx limit", () => vault.setRecipientPolicy(addr(recipientA), true, 0, E(1)), "Zero recipient transaction limit");
    await expectRevert("approved policy daily >= tx", () => vault.setRecipientPolicy(addr(recipientA), true, E(1), E(0.5)), "Recipient daily limit too low");
    await expectRevert("unapproved recipient blocked", () => vault.execute(addr(recipientA), E(0.1)), "Recipient not approved");
    await (await vault.setRecipientPolicy(addr(recipientA), true, E(0.8), E(2))).wait();
    await expectRevert("zero recipient execute blocked", () => vault.execute(ethers.ZeroAddress, E(0.1)), "Zero recipient");
    await expectRevert("vault self-payment blocked", () => vault.execute(vault.getAddress(), E(0.1)), "Vault cannot pay itself");
    await expectRevert("zero amount blocked", () => vault.execute(addr(recipientA), 0), "Zero amount");
    await expectRevert("global tx limit enforced", () => vault.execute(addr(recipientA), E(1.01)), "Transaction limit exceeded");
    await expectRevert("recipient tx limit enforced", () => vault.execute(addr(recipientA), E(0.9)), "Recipient transaction limit exceeded");
    await (await vault.execute(addr(recipientA), E(0.8))).wait();
    await (await vault.execute(addr(recipientA), E(0.8))).wait();
    await expectRevert("recipient daily limit enforced", () => vault.execute(addr(recipientA), E(0.5)), "Recipient daily limit exceeded");
    check("recipient daily spending tracked", (await vault.getRecipientDailySpending(addr(recipientA))) === E(1.6));
    await (await vault.setRecipientPolicy(addr(recipientB), true, E(1), E(3))).wait();
    await (await vault.execute(addr(recipientB), E(1))).wait();
    await expectRevert("global daily limit enforced across recipients", () => vault.execute(addr(recipientB), E(0.5)), "Global daily limit exceeded");
    check("global daily spending tracked", (await vault.getCurrentDaySpending()) === E(2.6));
    check("transaction count cumulative", (await vault.transactionCount()) === 3n);
    const lowVault = await freshVault(E(1), E(3), E(0.2));
    await (await lowVault.setRecipientPolicy(addr(recipientA), true, E(1), E(3))).wait();
    await expectRevert("insufficient balance blocked", () => lowVault.execute(addr(recipientA), E(0.5)), "Insufficient balance");

    // ---------------------------------------------------------------
    console.log("\n== 7. Daily reset (UTC day boundary) ==");
    const t = await now();
    await increaseTime(DAY - (t % DAY) + 5);
    check("global daily spending resets on new day (view)", (await vault.getCurrentDaySpending()) === 0n);
    check("recipient daily spending resets on new day (view)", (await vault.getRecipientDailySpending(addr(recipientA))) === 0n);
    await (await vault.execute(addr(recipientA), E(0.8))).wait();
    check("execution allowed again after reset", (await vault.getCurrentDaySpending()) === E(0.8));
    check("transaction count not reset", (await vault.transactionCount()) === 4n);

    // ---------------------------------------------------------------
    console.log("\n== 8. Policy updates preserve same-day accounting ==");
    await (await vault.execute(addr(recipientA), E(0.8))).wait();
    await (await vault.setRecipientPolicy(addr(recipientA), true, E(0.8), E(2))).wait();
    check("re-setting policy keeps recipient spending", (await vault.getRecipientDailySpending(addr(recipientA))) === E(1.6));
    await (await vault.setRecipientPolicy(addr(recipientA), false, 0, 0)).wait();
    await expectRevert("revoked recipient blocked", () => vault.execute(addr(recipientA), E(0.1)), "Recipient not approved");
    await (await vault.setRecipientPolicy(addr(recipientA), true, E(0.8), E(2))).wait();
    check("revoke + re-approve keeps spending", (await vault.getRecipientDailySpending(addr(recipientA))) === E(1.6));
    await expectRevert("re-approval cannot reset daily limit", () => vault.execute(addr(recipientA), E(0.5)), "Recipient daily limit exceeded");

    // ---------------------------------------------------------------
    console.log("\n== 9. Reentrancy attacks ==");
    vault = await freshVault(E(1), E(5));
    const reentrant = await deploy("V8SecurityFixtures.sol", "ReentrantExecutorV8", attacker, await vault.getAddress());
    const reAddr = await reentrant.getAddress();
    await (await vault.setRecipientPolicy(reAddr, true, E(1), E(5))).wait();
    await (await vault.setExecutor(reAddr, true)).wait();
    const balBefore = await provider.getBalance(vault.getAddress());
    await expectRevert("re-entrant execute reverts whole payment", () => reentrant.attack(E(1), E(1)), "Payment failed");
    check("vault balance unchanged after reentrancy attempt", (await provider.getBalance(vault.getAddress())) === balBefore);
    check("no spending recorded after reverted reentrancy", (await vault.getCurrentDaySpending()) === 0n);
    check("tx count unchanged after reverted reentrancy", (await vault.transactionCount()) === 0n);
    const escalator = await deploy("V8SecurityFixtures.sol", "PrivilegeEscalationRecipientV8", attacker, await vault.getAddress());
    await (await vault.setRecipientPolicy(escalator.getAddress(), true, E(1), E(5))).wait();
    await expectRevert("recipient callback cannot escalate privileges", () => vault.execute(escalator.getAddress(), E(0.1)), "Payment failed");
    const recOwner = await deploy("V8SecurityFixtures.sol", "RecoveryReentrancyOwnerV8", attacker);
    await (await recOwner.createVault(E(1), E(3))).wait();
    const recVaultAddr = await recOwner.vault();
    await fund({ getAddress: async () => recVaultAddr }, E(4));
    await (await recOwner.startRecovery()).wait();
    await increaseTime(DAY + 1);
    await expectRevert("re-entrant executeRecovery reverts", () => recOwner.finishRecovery(true), "Recovery transfer failed");
    const recVault = attach(recVaultAddr, attacker);
    check("funds preserved after recovery reentrancy", (await provider.getBalance(recVaultAddr)) === E(4));
    check("recovery still pending after failed reentrancy", (await recVault.recoveryReadyAt()) !== 0n);
    await (await recOwner.finishRecovery(false)).wait();
    check("non-reentrant recovery then succeeds", (await provider.getBalance(recVaultAddr)) === 0n);

    // ---------------------------------------------------------------
    console.log("\n== 10. Rejecting recipient and rollback ==");
    vault = await freshVault();
    const rejecting = await deploy("V8SecurityFixtures.sol", "RejectingRecipientV8", owner);
    await (await vault.setRecipientPolicy(rejecting.getAddress(), true, E(1), E(3))).wait();
    const b0 = await provider.getBalance(vault.getAddress());
    await expectRevert("payment to rejecting recipient reverts", () => vault.execute(rejecting.getAddress(), E(0.5)), "Payment failed");
    check("balance preserved after failed payment", (await provider.getBalance(vault.getAddress())) === b0);
    check("global spending rolled back", (await vault.getCurrentDaySpending()) === 0n);
    check("recipient spending rolled back", (await vault.getRecipientDailySpending(rejecting.getAddress())) === 0n);
    check("tx count rolled back", (await vault.transactionCount()) === 0n);

    // ---------------------------------------------------------------
    console.log("\n== 11. Refund accounting ==");
    await (await vault.setRecipientPolicy(addr(recipientA), true, E(1), E(3))).wait();
    await (await vault.execute(addr(recipientA), E(1))).wait();
    await (await recipientA.sendTransaction({ to: vault.getAddress(), value: E(1) })).wait();
    check("refund does not reverse global spending", (await vault.getCurrentDaySpending()) === E(1));
    check("refund does not reverse recipient spending", (await vault.getRecipientDailySpending(addr(recipientA))) === E(1));

    // ---------------------------------------------------------------
    console.log("\n== 12. Emergency pause ==");
    await (await vault.setPaused(true)).wait();
    await expectRevert("execution blocked while paused", () => vault.execute(addr(recipientA), E(0.1)), "Vault paused");
    await (await recipientB.sendTransaction({ to: vault.getAddress(), value: E(0.1) })).wait();
    check("deposits accepted while paused", true);
    await (await vault.setPaused(false)).wait();
    await (await vault.execute(addr(recipientA), E(0.1))).wait();
    check("execution resumes after unpause", (await vault.getCurrentDaySpending()) === E(1.1));

    // ---------------------------------------------------------------
    console.log("\n== 13. Recovery timing and cancellation ==");
    vault = await freshVault();
    await (await vault.setRecipientPolicy(addr(recipientA), true, E(1), E(3))).wait();
    await expectRevert("cancel with no recovery reverts", () => vault.cancelRecovery(), "No pending recovery");
    await expectRevert("execute with no recovery reverts", () => vault.executeRecovery(), "No pending recovery");
    await expectRevert("zero recovery recipient rejected", () => vault.initiateRecovery(ethers.ZeroAddress), "Zero recovery recipient");
    await expectRevert("vault recovery to itself rejected", () => vault.initiateRecovery(vault.getAddress()), "Vault cannot recover to itself");
    await (await vault.initiateRecovery(addr(recipientB))).wait();
    check("recovery initiation pauses vault", await vault.paused());
    await expectRevert("second recovery rejected", () => vault.initiateRecovery(addr(recipientA)), "Recovery already pending");
    await expectRevert("cannot unpause during recovery", () => vault.setPaused(false), "Recovery pending");
    await expectRevert("execution blocked during recovery", () => vault.execute(addr(recipientA), E(0.1)), "Vault paused");
    await expectRevert("recovery blocked before delay", () => vault.executeRecovery(), "Recovery delay active");
    await increaseTime(DAY - 120);
    await expectRevert("recovery blocked just before 24h", () => vault.executeRecovery(), "Recovery delay active");
    await (await vault.cancelRecovery()).wait();
    check("cancel clears recipient", (await vault.pendingRecoveryRecipient()) === ethers.ZeroAddress);
    check("cancel clears timer", (await vault.recoveryReadyAt()) === 0n);
    check("vault remains paused after cancel", await vault.paused());
    await (await vault.setPaused(false)).wait();
    await (await vault.execute(addr(recipientA), E(0.1))).wait();
    check("explicit unpause after cancel restores execution", true);

    // ---------------------------------------------------------------
    console.log("\n== 14. Recovery failure, deposits during recovery, balance at execution ==");
    vault = await freshVault(E(1), E(3), E(2));
    const rejector = await deploy("V8SecurityFixtures.sol", "RejectingRecipientV8", owner);
    await (await vault.initiateRecovery(rejector.getAddress())).wait();
    await (await recipientA.sendTransaction({ to: vault.getAddress(), value: E(1) })).wait();
    check("deposits accepted during pending recovery", (await provider.getBalance(vault.getAddress())) === E(3));
    await increaseTime(DAY + 1);
    await expectRevert("failed recovery reverts", () => vault.executeRecovery(), "Recovery transfer failed");
    check("funds preserved after failed recovery", (await provider.getBalance(vault.getAddress())) === E(3));
    check("pending recovery preserved after failure", (await vault.pendingRecoveryRecipient()) === (await rejector.getAddress()));
    await (await vault.cancelRecovery()).wait();
    await (await vault.initiateRecovery(addr(recipientB))).wait();
    await (await stranger.sendTransaction({ to: vault.getAddress(), value: E(0.5) })).wait();
    await increaseTime(DAY + 1);
    const rb0 = await provider.getBalance(addr(recipientB));
    await (await vault.executeRecovery()).wait();
    check("recovery transfers full balance at execution time", (await provider.getBalance(addr(recipientB))) - rb0 === E(3.5));
    check("vault empty after recovery", (await provider.getBalance(vault.getAddress())) === 0n);
    check("recovery state cleared", (await vault.recoveryReadyAt()) === 0n);

    // ---------------------------------------------------------------
    console.log("\n== 15. Ownership / recovery interaction ==");
    vault = await freshVault();
    await (await vault.transferOwnership(addr(nominee))).wait();
    await (await vault.initiateRecovery(addr(recipientB))).wait();
    await expectRevert("nominee cannot accept during recovery", () => vault.connect(nominee).acceptOwnership(), "Recovery pending");
    await expectRevert("cannot nominate during recovery", () => vault.transferOwnership(addr(stranger)), "Recovery pending");
    await (await vault.cancelRecovery()).wait();
    await (await vault.connect(nominee).acceptOwnership()).wait();
    check("nominee can accept after recovery cancelled", (await vault.owner()) === (await addr(nominee)));
    check("vault still paused after ownership change", await vault.paused());
    await expectRevert("previous owner cannot start recovery", () => vault.connect(owner).initiateRecovery(addr(owner)), "Not owner");

    // ---------------------------------------------------------------
    console.log("\n== 16. Factory registry consistency after ownership transfer ==");
    const c2Vault = attach(createdAddr, creator2);
    await (await c2Vault.transferOwnership(addr(stranger))).wait();
    await (await c2Vault.connect(stranger).acceptOwnership()).wait();
    check("creator registry unchanged after transfer", (await factory.vaultOf(addr(creator2))) === createdAddr);
    check("vaultCreator unchanged after transfer", (await factory.vaultCreator(createdAddr)) === (await addr(creator2)));
    await expectRevert("original creator still cannot create second vault", () => factory.connect(creator2).createVault(E(1), E(2)), "Vault already exists");
    await (await factory.connect(stranger).createVault(E(1), E(2))).wait();
    check("new owner can create own vault as a creator", (await factory.vaultOf(addr(stranger))) !== createdAddr);

    // ---------------------------------------------------------------
    console.log("\n== 17. Guardian: setup and validation ==");
    vault = await freshVault();
    const guardian = stranger;
    const vG = vault.connect(guardian);
    check("no guardian by default", (await vault.guardian()) === ethers.ZeroAddress);
    await expectRevert("guardian actions need a guardian", () => vG.setGuardianLock(true), "Not guardian");
    await expectRevert("zero guardian rejected", () => vault.proposeGuardian(ethers.ZeroAddress), "Zero guardian");
    await expectRevert("owner cannot be guardian", () => vault.proposeGuardian(addr(owner)), "Owner cannot be guardian");
    await expectRevert("vault cannot be guardian", () => vault.proposeGuardian(vault.getAddress()), "Vault cannot be guardian");
    await expectRevert("stranger cannot set guardian", () => vault.connect(attacker).proposeGuardian(addr(attacker)), "Not owner");
    await (await vault.proposeGuardian(addr(guardian))).wait();
    check("first guardian set immediately", (await vault.guardian()) === (await addr(guardian)));
    await expectRevert("same guardian rejected", () => vault.proposeGuardian(addr(guardian)), "Already guardian");
    await expectRevert("guardian cannot be nominated owner", () => vault.transferOwnership(addr(guardian)), "Guardian cannot be owner");
    check("guardian is not an executor", !(await vault.isAuthorizedExecutor(addr(guardian))));
    await (await vault.setRecipientPolicy(addr(recipientA), true, E(1), E(3))).wait();
    await expectRevert("guardian cannot move funds", () => vG.execute(addr(recipientA), E(0.1)), "Not authorized executor");
    await expectRevert("guardian cannot start recovery", () => vG.initiateRecovery(addr(guardian)), "Not owner");
    await expectRevert("guardian cannot execute recovery", () => vG.executeRecovery(), "Not owner");
    await expectRevert("guardian cannot change policy", () => vG.setRecipientPolicy(addr(guardian), true, E(1), E(1)), "Not owner");

    // ---------------------------------------------------------------
    console.log("\n== 18. Guardian: stopping a compromised owner key ==");
    // The attacker holds the owner key (simulated by the owner signer) and starts a recovery to themselves.
    await (await vault.initiateRecovery(addr(attacker))).wait();
    await expectRevert("stranger cannot cancel recovery", () => vault.connect(recipientB).cancelRecovery(), "Not owner or guardian");
    await (await vG.cancelRecovery()).wait();
    check("guardian cancelled malicious recovery", (await vault.recoveryReadyAt()) === 0n);
    check("vault stays paused after guardian cancel", await vault.paused());
    await (await vault.setPaused(false)).wait();
    await (await vG.setGuardianLock(true)).wait();
    check("guardian lock engaged", await vault.guardianLocked());
    await expectRevert("lock blocks payments", () => vault.execute(addr(recipientA), E(0.1)), "Guardian lock active");
    await expectRevert("lock blocks recovery initiation", () => vault.initiateRecovery(addr(attacker)), "Guardian lock active");
    await expectRevert("lock blocks ownership transfer", () => vault.transferOwnership(addr(attacker)), "Guardian lock active");
    await expectRevert("lock blocks guardian replacement", () => vault.proposeGuardian(addr(attacker)), "Guardian lock active");
    await expectRevert("owner cannot release guardian lock", () => vault.setGuardianLock(false), "Not guardian");
    await expectRevert("guardian cannot resign while locked", () => vG.resignGuardian(), "Release lock first");
    await (await recipientB.sendTransaction({ to: vault.getAddress(), value: E(0.1) })).wait();
    check("deposits still accepted while locked", true);
    await (await vG.setGuardianLock(false)).wait();
    await (await vault.execute(addr(recipientA), E(0.1))).wait();
    check("payments resume after guardian releases lock", (await vault.getCurrentDaySpending()) === E(0.1));

    // Recovery started before the lock cannot be executed while locked.
    await (await vault.initiateRecovery(addr(recipientB))).wait();
    await increaseTime(DAY + 1);
    await (await vG.setGuardianLock(true)).wait();
    await expectRevert("lock blocks executing a matured recovery", () => vault.executeRecovery(), "Guardian lock active");
    await (await vG.setGuardianLock(false)).wait();
    await (await vault.executeRecovery()).wait();
    check("owner can recover once guardian agrees", (await provider.getBalance(vault.getAddress())) === 0n);

    // Pending nomination made before a lock cannot be accepted during the lock.
    vault = await freshVault();
    await (await vault.proposeGuardian(addr(guardian))).wait();
    await (await vault.transferOwnership(addr(nominee))).wait();
    await (await vault.connect(guardian).setGuardianLock(true)).wait();
    await expectRevert("lock blocks accepting ownership", () => vault.connect(nominee).acceptOwnership(), "Guardian lock active");
    await (await vault.connect(guardian).setGuardianLock(false)).wait();

    // ---------------------------------------------------------------
    console.log("\n== 19. Guardian: replacement delay and veto ==");
    vault = await freshVault();
    await (await vault.proposeGuardian(addr(guardian))).wait();
    await (await vault.proposeGuardian(addr(attacker))).wait();
    check("replacement is pending, not immediate", (await vault.guardian()) === (await addr(guardian)));
    check("pending guardian recorded", (await vault.pendingGuardian()) === (await addr(attacker)));
    await expectRevert("replacement blocked before delay", () => vault.finalizeGuardianChange(), "Guardian change delay active");
    await expectRevert("stranger cannot cancel replacement", () => vault.connect(recipientB).cancelGuardianChange(), "Not owner or guardian");
    await (await vault.connect(guardian).cancelGuardianChange()).wait();
    check("current guardian vetoed replacement", (await vault.pendingGuardian()) === ethers.ZeroAddress);
    await expectRevert("nothing to finalize after veto", () => vault.finalizeGuardianChange(), "No pending guardian change");
    await (await vault.proposeGuardian(addr(recipientB))).wait();
    await increaseTime(DAY + 1);
    await expectRevert("stranger cannot finalize", () => vault.connect(attacker).finalizeGuardianChange(), "Not owner");
    await (await vault.finalizeGuardianChange()).wait();
    check("replacement takes effect after delay", (await vault.guardian()) === (await addr(recipientB)));
    await expectRevert("old guardian loses powers", () => vault.connect(guardian).setGuardianLock(true), "Not guardian");
    await (await vault.connect(recipientB).resignGuardian()).wait();
    check("guardian can resign", (await vault.guardian()) === ethers.ZeroAddress);
    await (await vault.proposeGuardian(addr(guardian))).wait();
    check("new first guardian set immediately after resignation", (await vault.guardian()) === (await addr(guardian)));

    // ---------------------------------------------------------------
    console.log("\n== 20. Review observations (non-failing) ==");
    const lu = vaultAbi.find((x) => x.type === "event" && x.name === "LimitsUpdated");
    if (lu) findings.push("LimitsUpdated event is declared but never emitted (limits are immutable).");
    findings.push("Without a guardian, nobody but the owner can cancel a recovery, so a stolen owner key can take the full balance after 24h. Configure a guardian (hardware wallet or trusted co-signer) for any vault holding meaningful value.");
    findings.push("A compromised owner can approve its own address as recipient and drain up to dailyLimit per day until the guardian locks the vault; the immutable limits bound this.");

    console.log(`\nALL ${passed} V8 SECURITY CHECKS PASSED`);
    if (findings.length) {
        console.log("\nReview observations:");
        findings.forEach((f, i) => console.log(`  ${i + 1}. ${f}`));
    }
}

main().catch((error) => {
    console.error(error.message || error);
    process.exit(1);
});
