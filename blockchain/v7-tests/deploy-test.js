const fs = require("fs");
const path = require("path");
const solc = require("solc");
const ganache = require("ganache");
const { ethers } = require("ethers");

async function main() {
    const vaultPath = path.resolve("../v7/AgentGuardVaultV7.sol");
    const factoryPath = path.resolve("../v7/AgentGuardFactoryV7.sol");

    const input = {
        language: "Solidity",
        sources: {
            "AgentGuardVaultV7.sol": {
                content: fs.readFileSync(vaultPath, "utf8")
            },
            "AgentGuardFactoryV7.sol": {
                content: fs.readFileSync(factoryPath, "utf8")
            }
        },
        settings: {
            optimizer: { enabled: true, runs: 200 },
            outputSelection: {
                "*": {
                    "*": ["abi", "evm.bytecode.object"]
                }
            }
        }
    };

    const output = JSON.parse(solc.compile(JSON.stringify(input)));

    if (output.errors) {
        for (const error of output.errors) {
            console.log(error.formattedMessage);
            if (error.severity === "error") {
                throw new Error("Compilation failed");
            }
        }
    }

    const artifact =
        output.contracts["AgentGuardFactoryV7.sol"]["AgentGuardFactoryV7"];

    const chain = ganache.provider({ logging: { quiet: true } });

    try {
        const provider = new ethers.BrowserProvider(chain);
        const signer = await provider.getSigner();
        const owner = await signer.getAddress();

        const Factory = new ethers.ContractFactory(
            artifact.abi,
            artifact.evm.bytecode.object,
            signer
        );

        console.log("Deploying AgentGuardFactoryV7...");

        const factory = await Factory.deploy();
        await factory.waitForDeployment();

        const factoryAddress = await factory.getAddress();

        console.log("Factory deployed:", factoryAddress);

        const tx = await factory.createVault(
            ethers.parseEther("1"),
            ethers.parseEther("3")
        );

        await tx.wait();

        const vaultAddress = await factory.vaultOf(owner);

        if (vaultAddress === ethers.ZeroAddress) {
            throw new Error("Vault creation failed");
        }

        const vaultArtifact =
            output.contracts["AgentGuardVaultV7.sol"]["AgentGuardVaultV7"];

        const vault = new ethers.Contract(
            vaultAddress,
            vaultArtifact.abi,
            signer
        );

        const vaultOwner = await vault.owner();

        if (vaultOwner.toLowerCase() !== owner.toLowerCase()) {
            throw new Error("Vault owner verification failed");
        }

        console.log("Vault created:", vaultAddress);
        console.log("Vault owner:", vaultOwner);
        console.log("Vault ownership: VERIFIED");
        console.log("LOCAL V7 DEPLOYMENT: PASSED");

    } finally {
        await chain.disconnect();
    }
}

main().catch(error => {
    console.error("TEST FAILED:", error);
    process.exitCode = 1;
});
