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

function compile() {
    const read = (f) => fs.readFileSync(path.join(__dirname, "..", "v7", f), "utf8").replace(/\r\n/g, "\n");
    const input = {
        language: "Solidity",
        sources: {
            "blockchain/v7/AgentGuardVaultV7.sol": { content: read("AgentGuardVaultV7.sol") },
            "blockchain/v7/AgentGuardFactoryV7.sol": { content: read("AgentGuardFactoryV7.sol") }
        },
        // Same settings as the recorded deployment input (artifacts/v7/input.json).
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
    return out.contracts;
}

// Strip the CBOR metadata trailer (its last 2 bytes give its length) and zero out
// immutable slots so that only the executable code is compared.
function normalise(hex, immutableRefs) {
    let code = hex.replace(/^0x/, "").toLowerCase();
    const bytes = Buffer.from(code, "hex");
    for (const refs of Object.values(immutableRefs || {})) {
        for (const { start, length } of refs) bytes.fill(0, start, start + length);
    }
    const metaLen = bytes.readUInt16BE(bytes.length - 2) + 2;
    return bytes.subarray(0, bytes.length - metaLen).toString("hex");
}

async function main() {
    const contracts = compile();
    const provider = new ethers.JsonRpcProvider(RPC);
    const net = await provider.getNetwork();
    if (net.chainId !== 97n) throw new Error(`Wrong network: chainId ${net.chainId}`);

    const targets = [
        ["AgentGuardFactoryV7", FACTORY, contracts["blockchain/v7/AgentGuardFactoryV7.sol"].AgentGuardFactoryV7],
        ["AgentGuardVaultV7", VAULT, contracts["blockchain/v7/AgentGuardVaultV7.sol"].AgentGuardVaultV7]
    ];

    let allMatch = true;
    console.log(`solc ${solc.version()}  |  RPC ${RPC}\n`);
    for (const [name, address, artifact] of targets) {
        const onchain = await provider.getCode(address);
        if (onchain === "0x") {
            console.log(`${name} ${address}: NO CODE ON CHAIN`);
            allMatch = false;
            continue;
        }
        const refs = artifact.evm.deployedBytecode.immutableReferences;
        const local = normalise(artifact.evm.deployedBytecode.object, refs);
        const remote = normalise(onchain, refs);
        const match = local === remote;
        allMatch = allMatch && match;
        console.log(`${name} ${address}: ${match ? "MATCHES repository source" : "DOES NOT MATCH"}`
            + `  (${remote.length / 2} bytes of code)`);
        if (!match) {
            console.log("  If the compiler version differs from the one used at deployment, install that"
                + " exact version (npm install solc@<version>) and run again.");
        }
    }
    console.log(allMatch ? "\nVERIFIED: deployed V7 code matches this repository."
        : "\nNOT VERIFIED: see details above.");
    process.exit(allMatch ? 0 : 1);
}

main().catch((error) => {
    console.error(error.shortMessage || error.message || error);
    process.exit(1);
});
