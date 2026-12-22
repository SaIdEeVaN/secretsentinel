// Deploy ScanRegistry to Sepolia (test funds only, dedicated publishing wallet).
//   SEPOLIA_RPC_URL=... ATTESTATION_PUBLISHER_KEY=... npm run deploy:sepolia
// The deploying key becomes owner AND initial publisher. Never reuse an
// application or treasury key here.
import { network } from "hardhat";

async function main() {
  const { ethers, networkName } = await network.create();
  if (!["sepolia", "default", "localhost"].includes(networkName)) {
    throw new Error(`Refusing to deploy to ${networkName}; this demo targets Sepolia only.`);
  }
  const [deployer] = await ethers.getSigners();
  const Factory = await ethers.getContractFactory("ScanRegistry");
  const registry = await Factory.deploy(deployer.address);
  await registry.waitForDeployment();
  console.log(`ScanRegistry deployed on ${networkName} at ${await registry.getAddress()}`);
  console.log(`Owner/publisher: ${deployer.address}`);
  console.log("Set ATTESTATION_CONTRACT_ADDRESS and TRUSTED_ATTESTATION_SIGNERS accordingly.");
}

main().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
