const fs = require("fs");
const path = require("path");
const solc = require("solc");

const sources = {
  "AgentGuardVaultV7.sol": {
    content: fs.readFileSync(
      path.join(__dirname, "../v7/AgentGuardVaultV7.sol"), "utf8"
    )
  },
  "AgentGuardFactoryV7.sol": {
    content: fs.readFileSync(
      path.join(__dirname, "../v7/AgentGuardFactoryV7.sol"), "utf8"
    )
  }
};

const input = {
  language: "Solidity",
  sources,
  settings: {
    optimizer: { enabled: true, runs: 200 },
    outputSelection: {
      "*": {
        "*": ["abi"]
      }
    }
  }
};

const compiled = JSON.parse(solc.compile(JSON.stringify(input)));

const errors = (compiled.errors || []).filter(
  e => e.severity === "error"
);

if (errors.length) {
  throw new Error(errors.map(e => e.formattedMessage).join("\n"));
}

const contracts = [
  ["AgentGuardVaultV7.sol", "AgentGuardVaultV7"],
  ["AgentGuardFactoryV7.sol", "AgentGuardFactoryV7"]
];

for (const [file, name] of contracts) {
  const abi = compiled.contracts[file][name].abi;
  const output = path.join(__dirname, "../..", `${name}.abi.json`);

  fs.writeFileSync(output, JSON.stringify(abi, null, 2));
  console.log(`Created ${name}.abi.json (${abi.length} ABI entries)`);
}
