// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console} from "forge-std/Test.sol";
import {SifixReputation} from "../src/SifixReputation.sol";

contract SifixReputationTest is Test {
    SifixReputation public reputation;
    
    address public alice = address(0x1);
    address public bob = address(0x2);
    address public maliciousContract = address(0x3);
    
    bytes32 public evidenceHash = keccak256("evidence_data");
    
    event SecurityReportSubmitted(
        uint256 indexed reportId,
        address indexed reporter,
        bytes32 indexed targetId,
        address target,
        SifixReputation.ThreatType threatType,
        bytes32 evidenceHash,
        uint8 severity,
        uint256 timestamp
    );
    
    event ReputationUpdated(
        bytes32 indexed targetId,
        address target,
        int256 newScore,
        uint256 totalReports
    );
    
    function setUp() public {
        reputation = new SifixReputation();
    }
    
    // ─── Basic Functionality Tests ───────────────────────────────────────────
    
    function test_SubmitReport() public {
        vm.prank(alice);
        
        vm.expectEmit(true, true, true, true);
        emit SecurityReportSubmitted(
            0,
            alice,
            keccak256(abi.encodePacked(maliciousContract)),
            maliciousContract,
            SifixReputation.ThreatType.PHISHING,
            evidenceHash,
            8,
            block.timestamp
        );
        
        reputation.submitReport(
            maliciousContract,
            SifixReputation.ThreatType.PHISHING,
            evidenceHash,
            8
        );
        
        (int256 score, uint256 reports) = reputation.getReputation(maliciousContract);
        assertEq(score, -8);
        assertEq(reports, 1);
    }
    
    function test_MultipleReports() public {
        // Alice reports
        vm.prank(alice);
        reputation.submitReport(
            maliciousContract,
            SifixReputation.ThreatType.DRAINER,
            evidenceHash,
            10
        );
        
        // Bob reports
        vm.prank(bob);
        reputation.submitReport(
            maliciousContract,
            SifixReputation.ThreatType.PHISHING,
            evidenceHash,
            7
        );
        
        (int256 score, uint256 reports) = reputation.getReputation(maliciousContract);
        assertEq(score, -17); // -10 + -7
        assertEq(reports, 2);
    }
    
    // ─── Anti-Double-Report Tests ────────────────────────────────────────────
    
    function test_RevertWhen_DoubleReport() public {
        vm.startPrank(alice);
        
        // First report succeeds
        reputation.submitReport(
            maliciousContract,
            SifixReputation.ThreatType.PHISHING,
            evidenceHash,
            5
        );
        
        // Second report from same reporter should fail
        vm.expectRevert(
            abi.encodeWithSelector(
                SifixReputation.AlreadyReported.selector,
                keccak256(abi.encodePacked(maliciousContract)),
                alice
            )
        );
        reputation.submitReport(
            maliciousContract,
            SifixReputation.ThreatType.DRAINER,
            evidenceHash,
            8
        );
        
        vm.stopPrank();
    }
    
    function test_HasReportedTarget() public {
        assertFalse(reputation.hasReportedTarget(maliciousContract, alice));
        
        vm.prank(alice);
        reputation.submitReport(
            maliciousContract,
            SifixReputation.ThreatType.PHISHING,
            evidenceHash,
            5
        );
        
        assertTrue(reputation.hasReportedTarget(maliciousContract, alice));
        assertFalse(reputation.hasReportedTarget(maliciousContract, bob));
    }
    
    // ─── Validation Tests ─────────────────────────────────────────────────────
    
    function test_RevertWhen_InvalidSeverity() public {
        vm.startPrank(alice);
        
        // Severity 0 should fail
        vm.expectRevert(
            abi.encodeWithSelector(SifixReputation.InvalidSeverity.selector, 0)
        );
        reputation.submitReport(
            maliciousContract,
            SifixReputation.ThreatType.PHISHING,
            evidenceHash,
            0
        );
        
        // Severity 11 should fail
        vm.expectRevert(
            abi.encodeWithSelector(SifixReputation.InvalidSeverity.selector, 11)
        );
        reputation.submitReport(
            maliciousContract,
            SifixReputation.ThreatType.PHISHING,
            evidenceHash,
            11
        );
        
        vm.stopPrank();
    }
    
    function test_RevertWhen_ZeroAddress() public {
        vm.prank(alice);
        vm.expectRevert(SifixReputation.InvalidTarget.selector);
        reputation.submitReport(
            address(0),
            SifixReputation.ThreatType.PHISHING,
            evidenceHash,
            5
        );
    }
    
    // ─── Risk Level Tests ─────────────────────────────────────────────────────
    
    function test_GetRiskLevel() public {
        // No reports = SAFE (0)
        assertEq(reputation.getRiskLevel(maliciousContract), 0);
        
        // -5 = LOW (1)
        vm.prank(alice);
        reputation.submitReport(maliciousContract, SifixReputation.ThreatType.SUSPICIOUS, evidenceHash, 5);
        assertEq(reputation.getRiskLevel(maliciousContract), 1);
        
        // -15 = MEDIUM (2)
        vm.prank(bob);
        reputation.submitReport(maliciousContract, SifixReputation.ThreatType.PHISHING, evidenceHash, 10);
        assertEq(reputation.getRiskLevel(maliciousContract), 2);
        
        // -40 = HIGH (3)
        vm.prank(address(0x4));
        reputation.submitReport(maliciousContract, SifixReputation.ThreatType.DRAINER, evidenceHash, 10);
        vm.prank(address(0x5));
        reputation.submitReport(maliciousContract, SifixReputation.ThreatType.DRAINER, evidenceHash, 10);
        vm.prank(address(0x6));
        reputation.submitReport(maliciousContract, SifixReputation.ThreatType.DRAINER, evidenceHash, 5);
        assertEq(reputation.getRiskLevel(maliciousContract), 3);
        
        // -60 = CRITICAL (4)
        vm.prank(address(0x7));
        reputation.submitReport(maliciousContract, SifixReputation.ThreatType.DRAINER, evidenceHash, 10);
        vm.prank(address(0x8));
        reputation.submitReport(maliciousContract, SifixReputation.ThreatType.DRAINER, evidenceHash, 10);
        assertEq(reputation.getRiskLevel(maliciousContract), 4);
    }
    
    // ─── View Function Tests ──────────────────────────────────────────────────
    
    function test_GetReport() public {
        vm.prank(alice);
        reputation.submitReport(
            maliciousContract,
            SifixReputation.ThreatType.HONEYPOT,
            evidenceHash,
            6
        );
        
        SifixReputation.SecurityReport memory report = reputation.getReport(0);
        assertEq(report.reporter, alice);
        assertEq(report.targetId, keccak256(abi.encodePacked(maliciousContract)));
        assertEq(uint8(report.threatType), uint8(SifixReputation.ThreatType.HONEYPOT));
        assertEq(report.evidenceHash, evidenceHash);
        assertEq(report.severity, 6);
    }
    
    function test_GetTotalReports() public {
        assertEq(reputation.getTotalReports(), 0);
        
        vm.prank(alice);
        reputation.submitReport(maliciousContract, SifixReputation.ThreatType.PHISHING, evidenceHash, 5);
        assertEq(reputation.getTotalReports(), 1);
        
        vm.prank(bob);
        reputation.submitReport(maliciousContract, SifixReputation.ThreatType.DRAINER, evidenceHash, 8);
        assertEq(reputation.getTotalReports(), 2);
    }
    
    // ─── Fuzz Tests ───────────────────────────────────────────────────────────
    
    function testFuzz_SubmitReport(address target, uint8 severity) public {
        vm.assume(target != address(0));
        vm.assume(severity >= 1 && severity <= 10);
        
        vm.prank(alice);
        reputation.submitReport(
            target,
            SifixReputation.ThreatType.SUSPICIOUS,
            evidenceHash,
            severity
        );
        
        (int256 score, uint256 reports) = reputation.getReputation(target);
        assertEq(score, -int256(uint256(severity)));
        assertEq(reports, 1);
    }
    
    function testFuzz_MultipleReporters(address[5] memory reporters, uint8[5] memory severities) public {
        address target = maliciousContract;
        int256 expectedScore = 0;
        
        for (uint256 i = 0; i < 5; i++) {
            vm.assume(reporters[i] != address(0));
            vm.assume(severities[i] >= 1 && severities[i] <= 10);
            
            // Skip if reporter already reported
            if (reputation.hasReportedTarget(target, reporters[i])) continue;
            
            vm.prank(reporters[i]);
            reputation.submitReport(
                target,
                SifixReputation.ThreatType.SUSPICIOUS,
                evidenceHash,
                severities[i]
            );
            
            expectedScore -= int256(uint256(severities[i]));
        }
        
        (int256 score,) = reputation.getReputation(target);
        assertEq(score, expectedScore);
    }
}
