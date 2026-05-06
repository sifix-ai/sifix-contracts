import { ethers } from "hardhat";

async function main() {
  console.log("🚀 Deploying SifixReputation contract to 0G testnet...\n");

  // Get deployer account
  const [deployer] = await ethers.getSigners();
  console.log("📝 Deploying with account:", deployer.address);
  
  const balance = await ethers.provider.getBalance(deployer.address);
  console.log("💰 Account balance:", ethers.formatEther(balance), "A0GI\n");

  // Deploy contract
  console.log("⏳ Deploying SifixReputation...");
  const SifixReputation = await ethers.getContractFactory("SifixReputation");
  const contract = await SifixReputation.deploy();
  
  await contract.waitForDeployment();
  const address = await contract.getAddress();

  console.log("✅ SifixReputation deployed to:", address);
  console.log("🔗 Explorer:", `https://chainscan-newton.0g.ai/address/${address}\n`);

  // Verify deployment
  console.log("🔍 Verifying deployment...");
  const totalReports = await contract.getTotalReports();
  console.log("   Total reports:", totalReports.toString());
  console.log("   Contract ready! ✨\n");

  // Save deployment info
  const deploymentInfo = {
    network: "0g-testnet",
    chainId: 16600,
    contract: "SifixReputation",
    address: address,
    deployer: deployer.address,
    timestamp: new Date().toISOString(),
    explorerUrl: `https://chainscan-newton.0g.ai/address/${address}`,
  };

  console.log("📋 Deployment Info:");
  console.log(JSON.stringify(deploymentInfo, null, 2));
  console.log("\n💡 Next steps:");
  console.log("   1. Update .env with CONTRACT_ADDRESS=" + address);
  console.log("   2. Update packages/agent/src/contracts/reputation.ts");
  console.log("   3. Test with: pnpm hardhat verify --network 0g-testnet " + address);
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error("❌ Deployment failed:", error);
    process.exit(1);
  });
