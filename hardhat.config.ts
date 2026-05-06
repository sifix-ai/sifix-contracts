import { HardhatUserConfig } from "hardhat/config";
import "@nomicfoundation/hardhat-toolbox";
import "@nomicfoundation/hardhat-verify";
import * as dotenv from "dotenv";

dotenv.config({ path: "../.env" });

const config: HardhatUserConfig = {
  solidity: {
    version: "0.8.24",
    settings: {
      optimizer: {
        enabled: true,
        runs: 200,
      },
      evmVersion: "cancun", // 0G Chain uses Cancun EVM
    },
  },
  networks: {
    hardhat: {
      chainId: 31337,
    },
    "0g-testnet": {
      url: process.env.ZG_CHAIN_RPC || "https://evmrpc-testnet.0g.ai",
      chainId: 16600,
      accounts: process.env.PRIVATE_KEY && process.env.PRIVATE_KEY.length === 66 
        ? [process.env.PRIVATE_KEY] 
        : [], // Only use if valid 32-byte hex key
      gasPrice: 20000000000, // 20 gwei
    },
  },
  paths: {
    sources: "./contracts",
    tests: "./test",
    cache: "./cache",
    artifacts: "./artifacts",
  },
  typechain: {
    outDir: "./typechain-types",
    target: "ethers-v6",
  },
  gasReporter: {
    enabled: process.env.REPORT_GAS === "true",
    currency: "USD",
  },
  etherscan: {
    apiKey: {
      "0g-testnet": "no-api-key-needed", // 0G testnet doesn't require API key
    },
    customChains: [
      {
        network: "0g-testnet",
        chainId: 16600,
        urls: {
          apiURL: "https://chainscan-newton.0g.ai/api",
          browserURL: "https://chainscan-newton.0g.ai",
        },
      },
    ],
  },
};

export default config;
