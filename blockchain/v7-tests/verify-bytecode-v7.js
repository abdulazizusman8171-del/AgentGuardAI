// Verifies that the contracts deployed on BNB Smart Chain Testnet were built from the
// V7 source in this repository. Read-only: it never signs or sends a transaction.
//
// Usage (needs internet):  node verify-bytecode-v7.js
// Optional: set BNB_TESTNET_RPC to use another RPC endpoint.

const fs = require("fs");
const path = require("path");
const solc = require("solc");
const { ethers } = require("ethers");

const FACTORY = "0xE570FC4c90224DEd39360539d1b334bAffC9448C";
const VAULT = "0x1f6bd4D8651e9439a69C400DE6314367eaF97c57";
const RPC = process.env.BNB_TESTNET_RPC || "https://data-seed-prebsc-1-s1.binance.org:8545";

// The deploy script (deploy-test.js) compiled the files under root-level names and read them
// from disk as-is (Windows checkouts may have CRLF line endings). Both the source names and the
// exact bytes feed the metadata hash of the vault bytecode embedded in the factory, so every
// combination is tried and the one that matches is reported.
const LAYOUTS = [
    { name: "root names (deploy-test.js)", vault: "AgentGuardVaultV7.sol", factory: "AgentGuardFactoryV7.sol" },
    { name: "repository paths", vault: "blockchain/v7/AgentGuardVaultV7.sol", factory: "blockchain/v7/AgentGuardFactoryV7.sol" },
];
const LINE_ENDINGS = [["LF", (t) => t.replace(/\r\n/g, "\n")], ["CRLF", (t) => t.replace(/\r\n/g, "\n").replace(/\n/g, "\r\n")]];

function compile(layout, normalise) {
    const read = (f) => normalise(fs.readFileSync(path.join(__dirname, "..", "v7", f), "utf8"));
    const input = {
        language: "Solidity",
        sources: {
            [layout.vault]: { content: read("AgentGuardVaultV7.sol") },
            [layout.factory]: { content: read("AgentGuardFactoryV7.sol") }
        },
        // Same settings as the recorded deployment input.
        settings: {
            optimizer: { enabled: true, runs: 200 },
            outputSelection: {
                "*": { "*": ["evm.deployedBytecode.object", "evm.deployedBytecode.immutableReferences"] }
            }
        }
    };
    const out = JSON.parse(solc.compile(JSON.stringify(input)));
    const errors = (out.errors || []).filter((e) => e.severity === "error");
    if (errors.length) throw new Error(errors.map((e) => e.formattedMessage).join("\n"));
    return {
        factory: out.contracts[layout.factory].AgentGuardFactoryV7,
        vault: out.contracts[layout.vault].AgentGuardVaultV7,
    };
}

// Strip the CBOR metadata trailer (its last 2 bytes give its length) and zero out
// immutable slots so that only the executable code is compared.
function normaliseCode(hex, immutableRefs) {
    let code = hex.replace(/^0x/, "").toLowerCase();
    const bytes = Buffer.from(code, "hex");
    for (const refs of Object.values(immutableRefs || {})) {
        for (const { start, length } of refs) bytes.fill(0, start, start + length);
    }
    const metaLen = bytes.readUInt16BE(bytes.length - 2) + 2;
    return bytes.subarray(0, bytes.length - metaLen).toString("hex");
}

// Remove every embedded Solidity metadata blob (the factory carries the vault's creation code,
// which has its own blob in the middle). What is left is pure executable logic.
const META_RE = /a264697066735822[0-9a-f]{68}64736f6c6343[0-9a-f]{6}0033/g;
const stripAllMeta = (hex) => hex.replace(META_RE, "");
const metaHashes = (hex) => [...hex.matchAll(/a264697066735822([0-9a-f]{68})/g)].map((m) => m[1].slice(4, 20));

function firstDiff(a, b) {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i += 2) if (a.slice(i, i + 2) !== b.slice(i, i + 2)) return i / 2;
    return a.length === b.length ? -1 : n / 2;
}

async function main() {
    const provider = new ethers.JsonRpcProvider(RPC);
    const net = await provider.getNetwork();
    if (net.chainId !== 97n) throw new Error(`Wrong network: chainId ${net.chainId}`);
    const onchain = { factory: await provider.getCode(FACTORY), vault: await provider.getCode(VAULT) };
    if (onchain.factory === "0x" || onchain.vault === "0x") throw new Error("No code at a V7 address");

    console.log(`solc ${solc.version()}  |  RPC ${RPC}\n`);
    const results = { factory: null, vault: null };
    for (const layout of LAYOUTS) {
        for (const [endingName, normalise] of LINE_ENDINGS) {
            const built = compile(layout, normalise);
            for (const which of ["factory", "vault"]) {
                if (results[which]) continue;
                const refs = built[which].evm.deployedBytecode.immutableReferences;
                if (normaliseCode(built[which].evm.deployedBytecode.object, refs) === normaliseCode(onchain[which], refs)) {
                    results[which] = `${layout.name}, ${endingName} line endings`;
                }
            }
        }
    }
    // Diagnose a factory mismatch: is the logic different, or only the embedded fingerprint?
    let logicOnly = null;
    if (!results.factory) {
        const deployed = normaliseCode(onchain.factory, {});
        console.log("Factory diagnosis:");
        console.log(`  deployed  ${deployed.length / 2} bytes, metadata ids ${metaHashes(deployed).join(", ") || "none"}`);
        for (const layout of LAYOUTS) {
            for (const [endingName, normalise] of LINE_ENDINGS) {
                const built = compile(layout, normalise).factory.evm.deployedBytecode;
                const mine = normaliseCode(built.object, built.immutableReferences);
                const same = stripAllMeta(mine) === stripAllMeta(deployed);
                if (same && !logicOnly) logicOnly = `${layout.name}, ${endingName}`;
                console.log(`  ${layout.name}, ${endingName}: ${mine.length / 2} bytes, ids ${metaHashes(mine).join(", ")}, ` +
                    (same ? "logic IDENTICAL (only metadata differs)" : `logic differs from byte ${firstDiff(stripAllMeta(mine), stripAllMeta(deployed))}`));
            }
        }
        console.log("");
    }
    const show = (label, address, which) => console.log(`${label} ${address}: ` +
        (results[which] ? `MATCHES repository source (${results[which]})` : "DOES NOT MATCH any tried build"));
    show("AgentGuardFactoryV7", FACTORY, "factory");
    show("AgentGuardVaultV7", VAULT, "vault");
    const ok = results.factory && results.vault;
    if (ok) console.log("\nVERIFIED: deployed V7 code matches this repository.");
    else if (results.vault && logicOnly) console.log("\nLOGIC VERIFIED: the factory's executable code is identical to this repository " +
        `(${logicOnly}). Only the embedded source fingerprint differs, meaning the vault source file at deploy time ` +
        "differed in comments/whitespace/text, not in code.");
    else console.log("\nNOT VERIFIED. Check the compiler version first: the deployment used solc 0.8.24 (npm install solc@0.8.24 --no-save).");
    process.exit(ok || (results.vault && logicOnly) ? 0 : 1);
}

main().catch((error) => {
    console.error(error.shortMessage || error.message || error);
    process.exit(1);
});
