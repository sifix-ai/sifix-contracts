import { expect } from "chai";
import { ethers } from "hardhat";
import { SifixReputation } from "../typechain-types";
import { SignerWithAddress } from "@nomicfoundation/hardhat-ethers/signers";

describe("SifixReputation", function () {
  let contract: SifixReputation;
  let owner: SignerWithAddress;
  let reporter1: SignerWithAddress;
  let reporter2: SignerWithAddress;
  let targetAddress: SignerWithAddress;

  const EVIDENCE_HASH = ethers.keccak256(ethers.toUtf8Bytes("evidence-data"));

  beforeEach(async function () {
    [owner, reporter1, reporter2, targetAddress] = await ethers.getSigners();

    const SifixReputation = await ethers.getContractFactory("SifixReputation");
    contract = await SifixReputation.deploy();
    await contract.waitForDeployment();
  });

  describe("Deployment", function () {
    it("Should deploy with zero reports", async function () {
      expect(await contract.getTotalReports()).to.equal(0);
    });
  });

  describe("Submit Report", function () {
    it("Should submit a report successfully", async function () {
      await expect(
        contract.connect(reporter1).submitReport(
          targetAddress.address,
          0, // PHISHING
          EVIDENCE_HASH,
          8 // severity
        )
      )
        .to.emit(contract, "SecurityReportSubmitted")
        .to.emit(contract, "ReputationUpdated");

      const [score, reports] = await contract.getReputation(targetAddress.address);
      expect(score).to.equal(-8);
      expect(reports).to.equal(1);
    });

    it("Should prevent double reporting", async function () {
      // First report succeeds
      await contract.connect(reporter1).submitReport(
        targetAddress.address,
        0,
        EVIDENCE_HASH,
        5
      );

      // Second report from same reporter should fail
      await expect(
        contract.connect(reporter1).submitReport(
          targetAddress.address,
          1,
          EVIDENCE_HASH,
          3
        )
      ).to.be.revertedWithCustomError(contract, "AlreadyReported");
    });

    it("Should allow multiple reporters for same target", async function () {
      // Reporter 1
      await contract.connect(reporter1).submitReport(
        targetAddress.address,
        0,
        EVIDENCE_HASH,
        5
      );

      // Reporter 2 (different reporter, same target)
      await contract.connect(reporter2).submitReport(
        targetAddress.address,
        1,
        EVIDENCE_HASH,
        3
      );

      const [score, reports] = await contract.getReputation(targetAddress.address);
      expect(score).to.equal(-8); // -5 + -3
      expect(reports).to.equal(2);
    });

    it("Should reject invalid severity", async function () {
      await expect(
        contract.connect(reporter1).submitReport(
          targetAddress.address,
          0,
          EVIDENCE_HASH,
          0 // Invalid: must be 1-10
        )
      ).to.be.revertedWithCustomError(contract, "InvalidSeverity");

      await expect(
        contract.connect(reporter1).submitReport(
          targetAddress.address,
          0,
          EVIDENCE_HASH,
          11 // Invalid: must be 1-10
        )
      ).to.be.revertedWithCustomError(contract, "InvalidSeverity");
    });

    it("Should reject zero address", async function () {
      await expect(
        contract.connect(reporter1).submitReport(
          ethers.ZeroAddress,
          0,
          EVIDENCE_HASH,
          5
        )
      ).to.be.revertedWithCustomError(contract, "InvalidTarget");
    });
  });

  describe("Reputation Queries", function () {
    it("Should return zero reputation for unreported address", async function () {
      const [score, reports] = await contract.getReputation(targetAddress.address);
      expect(score).to.equal(0);
      expect(reports).to.equal(0);
    });

    it("Should aggregate reputation from multiple reports", async function () {
      await contract.connect(reporter1).submitReport(
        targetAddress.address,
        0,
        EVIDENCE_HASH,
        10 // Critical
      );

      await contract.connect(reporter2).submitReport(
        targetAddress.address,
        1,
        EVIDENCE_HASH,
        7
      );

      const [score, reports] = await contract.getReputation(targetAddress.address);
      expect(score).to.equal(-17);
      expect(reports).to.equal(2);
    });

    it("Should check hasReportedTarget correctly", async function () {
      expect(
        await contract.hasReportedTarget(targetAddress.address, reporter1.address)
      ).to.be.false;

      await contract.connect(reporter1).submitReport(
        targetAddress.address,
        0,
        EVIDENCE_HASH,
        5
      );

      expect(
        await contract.hasReportedTarget(targetAddress.address, reporter1.address)
      ).to.be.true;

      expect(
        await contract.hasReportedTarget(targetAddress.address, reporter2.address)
      ).to.be.false;
    });
  });

  describe("Risk Level", function () {
    it("Should return SAFE (0) for unreported address", async function () {
      expect(await contract.getRiskLevel(targetAddress.address)).to.equal(0);
    });

    it("Should return LOW (1) for score -1 to -10", async function () {
      await contract.connect(reporter1).submitReport(
        targetAddress.address,
        0,
        EVIDENCE_HASH,
        5
      );
      expect(await contract.getRiskLevel(targetAddress.address)).to.equal(1);
    });

    it("Should return MEDIUM (2) for score -11 to -30", async function () {
      await contract.connect(reporter1).submitReport(
        targetAddress.address,
        0,
        EVIDENCE_HASH,
        10
      );
      await contract.connect(reporter2).submitReport(
        targetAddress.address,
        1,
        EVIDENCE_HASH,
        5
      );
      expect(await contract.getRiskLevel(targetAddress.address)).to.equal(2);
    });

    it("Should return HIGH (3) for score -31 to -50", async function () {
      // Submit multiple reports to reach -40
      await contract.connect(reporter1).submitReport(
        targetAddress.address,
        0,
        EVIDENCE_HASH,
        10
      );
      
      // Get fresh signers to avoid reusing reporter1/reporter2
      const signers = await ethers.getSigners();
      await contract.connect(signers[3]).submitReport(
        targetAddress.address,
        1,
        EVIDENCE_HASH,
        10
      );
      await contract.connect(signers[4]).submitReport(
        targetAddress.address,
        2,
        EVIDENCE_HASH,
        10
      );
      await contract.connect(signers[5]).submitReport(
        targetAddress.address,
        3,
        EVIDENCE_HASH,
        10
      );

      expect(await contract.getRiskLevel(targetAddress.address)).to.equal(3);
    });

    it("Should return CRITICAL (4) for score < -50", async function () {
      // Submit 6 reports with severity 10 each = -60
      const signers = await ethers.getSigners();
      for (let i = 0; i < 6; i++) {
        await contract.connect(signers[i]).submitReport(
          targetAddress.address,
          0,
          EVIDENCE_HASH,
          10
        );
      }

      expect(await contract.getRiskLevel(targetAddress.address)).to.equal(4);
    });
  });

  describe("Report Storage", function () {
    it("Should store and retrieve report details", async function () {
      await contract.connect(reporter1).submitReport(
        targetAddress.address,
        2, // HONEYPOT
        EVIDENCE_HASH,
        7
      );

      const report = await contract.getReport(0);
      expect(report.reporter).to.equal(reporter1.address);
      expect(report.threatType).to.equal(2);
      expect(report.evidenceHash).to.equal(EVIDENCE_HASH);
      expect(report.severity).to.equal(7);
    });

    it("Should increment report IDs", async function () {
      await contract.connect(reporter1).submitReport(
        targetAddress.address,
        0,
        EVIDENCE_HASH,
        5
      );

      const [addr2] = await ethers.getSigners();
      await contract.connect(reporter2).submitReport(
        addr2.address,
        1,
        EVIDENCE_HASH,
        3
      );

      expect(await contract.getTotalReports()).to.equal(2);
    });
  });
});
