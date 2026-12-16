// AgentGuardAI V8 model-based fuzz test (roadmap Phase 6).
//
// Runs long random sequences of operations against AgentGuardVaultV8 on a local
// Ganache chain and, after every step, checks the vault against an independent
// JavaScript reference model plus global safety invariants:
//
//   I1  global spending today never exceeds dailyLimit
//   I2  each recipient's spending today matches exact accounting (payments only, reset daily)
//   I3  vault balance == deposits - successful payments - recovered funds
//   I4  every payment succeeds exactly when the model says it must (and fails otherwise)
//   I5  strangers and the guardian never move funds
//   I6  while the guardian lock is on, no payment, recovery or ownership change succeeds
//
// Usage: node fuzz-invariants-v8.js [seeds=3] [steps=250]

const fs = require("fs");
const path = require("path");
const solc = require("solc");
const ganache = require("ganache");
const { ethers } = require("ethers");

const DAY = 86400;
const E = (n) => ethers.parseEther(String(n));
const SEEDS = Number(process.argv[2] || 3);
const STEPS = Number(process.argv[3] || 250);

function compile() {
    const src = fs.readFileSync(path.join(__dirname, "..", "v8", "AgentGuardVaultV8.sol"), "utf8");
    const out = JSON.parse(solc.compile(JSON.stringify({
        language: "Solidity",
        sources: { "AgentGuardVaultV8.sol": { content: src } },
        settings: { optimizer: { enabled: true, runs: 200 }, evmVersion: "paris",
            outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } } }
    })));
    const errors = (out.errors || []).filter((e) => e.severity === "error");
    if (errors.length) throw new Error(errors.map((e) => e.formattedMessage).join("\n"));
    return out.contracts["AgentGuardVaultV8.sol"].AgentGuardVaultV8;
}

function rng(seed) { // mulberry32, deterministic per seed
    let a = seed >>> 0;
    return () => {
        a = (a + 0x6D2B79F5) >>> 0;
        let t = a;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

async function runSeed(artifact, seed) {
    const rand = rng(seed);
    const pick = (arr) => arr[Math.floor(rand() * arr.length)];
    const chain = ganache.provider({ logging: { quiet: true }, chain: { hardfork: "shanghai", vmErrorsOnRPCResponse: true },
        wallet: { totalAccounts: 9, defaultBalance: 100000 } });
    const provider = new ethers.BrowserProvider(chain, undefined, { cacheTimeout: -1 });
    const s = [];
    for (let i = 0; i < 9; i++) s.push(await provider.getSigner(i));
    const [owner, executor, guardian, stranger, recA, recB, recC, recoveryTo, depositor] = s;
    const addr = {};
    for (const [name, signer] of Object.entries({ owner, executor, guardian, stranger, recA, recB, recC, recoveryTo, depositor })) {
        addr[name] = (await signer.getAddress()).toLowerCase();
    }

    const TX_LIMIT = E(1), DAILY = E(3);
    const factory = new ethers.ContractFactory(artifact.abi, artifact.evm.bytecode.object, owner);
    const vault = await factory.deploy(addr.owner, TX_LIMIT, DAILY);
    await vault.waitForDeployment();
    const vaultAddress = (await vault.getAddress()).toLowerCase();

    // ---- reference model ------------------------------------------------
    const m = {
        balance: 0n, paused: false, locked: false, recoveryReadyAt: 0, recoveryTo: null,
        executors: new Set([addr.owner]), guardian: null,
        day: -1, spent: 0n, policies: {}, // recipient -> {approved, tx, daily, day, spent}
        deposits: 0n, paid: 0n, recovered: 0n,
    };
    const now = async () => Number((await provider.getBlock("latest")).timestamp);
    const rollDay = (ts) => {
        const d = Math.floor(ts / DAY);
        if (d !== m.day) { m.day = d; m.spent = 0n; }
        for (const p of Object.values(m.policies)) if (p.day !== d) { p.day = d; p.spent = 0n; }
    };
    async function send(signer, fn, ...args) {
        try {
            const tx = await vault.connect(signer)[fn](...args);
            const receipt = await tx.wait();
            return { ok: receipt.status === 1, ts: Number((await provider.getBlock(receipt.blockNumber)).timestamp) };
        } catch (error) {
            return { ok: false, ts: null };
        }
    }
    async function advance(seconds) {
        await provider.send("evm_increaseTime", [seconds]);
        await provider.send("evm_mine", []);
        const t = await now();
        const intoDay = t % DAY;
        if (intoDay > DAY - 600) { // keep every operation clear of midnight so the model's day is exact
            await provider.send("evm_increaseTime", [DAY - intoDay + 60]);
            await provider.send("evm_mine", []);
        }
    }

    let checks = 0;
    const stats = { paymentsOk: 0, paymentsRejected: 0, recoveries: 0, locks: 0 };
    const fail = (msg) => { throw new Error(`seed ${seed}: ${msg}`); };
    const actors = { owner, executor, guardian, stranger };
    const recipients = ["recA", "recB", "recC"];

    await advance(0);
    // Realistic starting point: funded vault, two approved recipients, an authorized executor.
    await (await depositor.sendTransaction({ to: vaultAddress, value: E(20) })).wait();
    m.balance += E(20); m.deposits += E(20);
    rollDay(await now());
    for (const [name, tx, daily] of [["recA", E(1), E(2)], ["recB", E(0.5), E(1.5)]]) {
        if (!(await send(owner, "setRecipientPolicy", addr[name], true, tx, daily)).ok) fail("setup policy");
        m.policies[addr[name]] = { approved: true, tx, daily, day: m.day, spent: 0n };
    }
    if (!(await send(owner, "setExecutor", addr.executor, true)).ok) fail("setup executor");
    m.executors.add(addr.executor);
    for (let step = 0; step < STEPS; step++) {
        const r = rand();
        const t0 = await now();
        rollDay(t0);
        let op = "";
        if (rand() < 0.08) {
            // housekeeping: a real owner and guardian return the vault to normal operation
            if (m.locked) { const u = await send(guardian, "setGuardianLock", false); if (u.ok) m.locked = false; }
            if (m.recoveryReadyAt !== 0) { const c = await send(owner, "cancelRecovery"); if (c.ok) { m.recoveryReadyAt = 0; m.recoveryTo = null; } }
            if (m.paused) { const u = await send(owner, "setPaused", false); if (u.ok) m.paused = false; }
            if (m.balance < E(3)) {
                await (await depositor.sendTransaction({ to: vaultAddress, value: E(10) })).wait();
                m.balance += E(10); m.deposits += E(10);
            }
            op = "housekeeping";
        } else if (r < 0.40) {
            // ---- payment attempt (I4, I5, I6) ----
            const who = pick(["owner", "executor", "executor", "guardian", "stranger"]);
            const to = pick(recipients);
            const amount = E(pick(["0.1", "0.1", "0.2", "0.25", "0.3", "0.5", "0.5", "0.9", "1", "1.2", "2"]));
            const pol = m.policies[addr[to]];
            const expected = Boolean(m.executors.has(addr[who]) && !m.paused && !m.locked && m.recoveryReadyAt === 0
                && pol && pol.approved && amount > 0n && amount <= TX_LIMIT && amount <= pol.tx
                && m.spent + amount <= DAILY && pol.spent + amount <= pol.daily && m.balance >= amount);
            const res = await send(actors[who], "execute", addr[to], amount);
            op = `execute ${who}->${to} ${ethers.formatEther(amount)} expected=${expected} got=${res.ok}`;
            if (res.ok !== expected) fail(`model mismatch at step ${step}: ${op}`);
            if (res.ok && (who === "stranger" || who === "guardian")) fail(`I5 violated: ${op}`);
            if (res.ok && m.locked) fail(`I6 violated: ${op}`);
            if (res.ok) { m.spent += amount; pol.spent += amount; m.balance -= amount; m.paid += amount; }
            res.ok ? stats.paymentsOk++ : stats.paymentsRejected++;
            if (!res.ok) {
                const why = !m.executors.has(addr[who]) ? "caller" : m.paused ? "paused" : m.locked ? "locked"
                    : m.recoveryReadyAt ? "recovery" : !(pol && pol.approved) ? "unapproved" : amount > TX_LIMIT || amount > pol.tx
                    ? "tx-limit" : m.spent + amount > DAILY || pol.spent + amount > pol.daily ? "daily-limit" : "balance";
                stats.why = stats.why || {};
                stats.why[why] = (stats.why[why] || 0) + 1;
            }
        } else if (r < 0.50) {
            const amount = E(pick(["0.5", "1", "2", "5"]));
            await (await depositor.sendTransaction({ to: vaultAddress, value: amount })).wait();
            m.balance += amount; m.deposits += amount; op = "deposit";
        } else if (r < 0.60) {
            const to = pick(recipients);
            const approved = rand() < 0.85;
            const tx = E(pick(["0.3", "0.5", "1"]));
            const daily = tx * BigInt(1 + Math.floor(rand() * 3));
            const res = await send(owner, "setRecipientPolicy", addr[to], approved, approved ? tx : 0n, approved ? daily : 0n);
            if (res.ok) {
                const prev = m.policies[addr[to]] || { day: m.day, spent: 0n };
                m.policies[addr[to]] = { approved, tx: approved ? tx : 0n, daily: approved ? daily : 0n, day: prev.day, spent: prev.spent };
            }
            op = `policy ${to} ok=${res.ok}`;
        } else if (r < 0.66) {
            const authorized = rand() < 0.75;
            const res = await send(owner, "setExecutor", addr.executor, authorized);
            if (res.ok) authorized ? m.executors.add(addr.executor) : m.executors.delete(addr.executor);
            op = "setExecutor";
        } else if (r < 0.72) {
            const target = rand() < 0.25;
            if (!target && m.recoveryReadyAt !== 0 && rand() < 0.7) {
                const c = await send(owner, "cancelRecovery");
                if (c.ok) { m.recoveryReadyAt = 0; m.recoveryTo = null; }
            }
            const res = await send(owner, "setPaused", target);
            const expected = target || m.recoveryReadyAt === 0;
            if (res.ok !== expected) fail(`setPaused(${target}) expected ${expected} got ${res.ok}`);
            if (res.ok) m.paused = target;
            op = "setPaused";
        } else if (r < 0.80) {
            await advance(pick([600, 3600, 6 * 3600, DAY, DAY + 3600]));
            if (m.locked && rand() < 0.5) {
                const u = await send(guardian, "setGuardianLock", false);
                if (u.ok) m.locked = false;
            }
            op = "time";
        } else if (r < 0.83) {
            const res = await send(owner, "initiateRecovery", addr.recoveryTo);
            const expected = m.recoveryReadyAt === 0 && !m.locked;
            if (res.ok !== expected) fail(`initiateRecovery expected ${expected} got ${res.ok}`);
            if (res.ok && m.locked) fail("I6 violated: recovery initiated while locked");
            if (res.ok) { m.recoveryReadyAt = res.ts + DAY; m.recoveryTo = addr.recoveryTo; m.paused = true; }
            op = "initiateRecovery";
        } else if (r < 0.89) {
            const who = pick(["owner", "guardian", "stranger"]);
            const res = await send(actors[who], "cancelRecovery");
            const allowed = who === "owner" || (who === "guardian" && m.guardian === addr.guardian);
            const expected = allowed && m.recoveryReadyAt !== 0;
            if (res.ok !== expected) fail(`cancelRecovery by ${who} expected ${expected} got ${res.ok}`);
            if (res.ok) { m.recoveryReadyAt = 0; m.recoveryTo = null; }
            op = "cancelRecovery";
        } else if (r < 0.93) {
            const t = await now();
            const res = await send(owner, "executeRecovery");
            if (res.ok && m.locked) fail("I6 violated: recovery executed while locked");
            if (res.ok && (m.recoveryReadyAt === 0 || res.ts < m.recoveryReadyAt)) fail("recovery executed before its delay");
            if (!res.ok && m.recoveryReadyAt !== 0 && !m.locked && t + 1 >= m.recoveryReadyAt + 5) {
                fail("matured recovery failed to execute");
            }
            if (res.ok) { m.recovered += m.balance; m.balance = 0n; m.recoveryReadyAt = 0; m.recoveryTo = null; stats.recoveries++; }
            op = "executeRecovery";
        } else if (r < 0.95) {
            if (m.guardian === null) {
                const res = await send(owner, "proposeGuardian", addr.guardian);
                if (res.ok) m.guardian = addr.guardian;
                op = "proposeGuardian";
            } else {
                op = "noop";
            }
        } else {
            const who = pick(["guardian", "owner", "stranger"]);
            const target = rand() < 0.5;
            const res = await send(actors[who], "setGuardianLock", target);
            const expected = who === "guardian" && m.guardian === addr.guardian;
            if (res.ok !== expected) fail(`setGuardianLock by ${who} expected ${expected} got ${res.ok}`);
            if (res.ok) m.locked = target;
            if (res.ok && target) stats.locks++;
            if (m.locked) {
                const ownership = await send(owner, "transferOwnership", addr.stranger);
                if (ownership.ok) fail("I6 violated: ownership transfer while locked");
            }
            op = "guardianLock";
        }

        // ---- invariants after every step ----
        rollDay(await now());
        const onchainBalance = await provider.getBalance(vaultAddress);
        const daySpent = await vault.getCurrentDaySpending();
        if (daySpent > DAILY) fail(`I1 violated: day spent ${daySpent}`);
        for (const name of recipients) {
            const pol = m.policies[addr[name]];
            const spent = await vault.getRecipientDailySpending(addr[name]);
            // Lowering a limit keeps same-day spending (by spec), so compare exact accounting instead;
            // I4 already proves no payment ever pushes spending past the limit in force.
            const expectedSpent = pol && pol.day === m.day ? pol.spent : 0n;
            if (spent !== expectedSpent) fail(`I2 violated for ${name}: on-chain ${spent} model ${expectedSpent} after ${op}`);
        }
        if (onchainBalance !== m.deposits - m.paid - m.recovered) fail(`I3 violated: balance ${onchainBalance} after ${op}`);
        if (onchainBalance !== m.balance) fail(`model balance drift after ${op}`);
        if ((await vault.paused()) !== m.paused) fail(`paused drift after ${op}`);
        if ((await vault.guardianLocked()) !== m.locked) fail(`lock drift after ${op}`);
        checks += 6;
    }
    return { checks, stats, paid: ethers.formatEther(m.paid), recovered: ethers.formatEther(m.recovered) };
}

(async () => {
    const artifact = compile();
    let total = 0;
    for (let seed = 1; seed <= SEEDS; seed++) {
        const result = await runSeed(artifact, seed * 7919);
        total += result.checks;
        const st = result.stats;
        console.log(`seed ${seed * 7919}: ${STEPS} steps, ${result.checks} invariant checks passed | payments `
            + `${st.paymentsOk} ok / ${st.paymentsRejected} rejected (all as predicted), recoveries ${st.recoveries}, `
            + `guardian locks ${st.locks}, paid ${result.paid}`);
        console.log(`   rejection reasons covered: ${JSON.stringify(st.why)}`);
        if (st.paymentsOk < 10 || st.paymentsRejected < 10) throw new Error(`seed ${seed * 7919}: weak coverage`);
    }
    console.log(`ALL ${SEEDS} FUZZ RUNS PASSED (${SEEDS * STEPS} steps, ${total} invariant checks)`);
})().catch((error) => {
    console.error(error.message || error);
    process.exit(1);
});
