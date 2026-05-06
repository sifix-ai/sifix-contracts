// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title SifixReputation
 * @notice Community-driven security reputation system for wallet addresses
 * @dev Inspired by Doman Protocol's ScamReporter pattern
 * 
 * Architecture:
 * - On-chain: reputation scores + evidence hashes
 * - Off-chain (0G Storage): full threat analysis JSON
 * - Anti-double-report: 1 report per (target, reporter) pair
 * 
 * Integration:
 * - SIFIX Agent detects threat → stores evidence in 0G Storage → submits report
 * - Browser Extension queries reputation on page load
 * - Indexer aggregates scores from SecurityReportSubmitted events
 */
contract SifixReputation {
    // ─── Types ───────────────────────────────────────────────────────────────

    enum ThreatType {
        PHISHING,      // 0: Fake login pages, credential theft
        DRAINER,       // 1: Malicious approval draining
        HONEYPOT,      // 2: Can't sell after buy
        RUG_PULL,      // 3: Liquidity removal scam
        SUSPICIOUS     // 4: Generic suspicious behavior
    }

    struct SecurityReport {
        address reporter;
        bytes32 targetId;      // keccak256(abi.encodePacked(target))
        ThreatType threatType;
        bytes32 evidenceHash;  // Root hash of evidence stored in 0G Storage
        uint256 timestamp;
        uint8 severity;        // 1-10 (10 = critical)
    }

    // ─── State ───────────────────────────────────────────────────────────────

    /// @notice Anti-double-report: targetId → reporter → hasReported
    mapping(bytes32 => mapping(address => bool)) public hasReported;

    /// @notice Reputation score per target (negative = bad, 0 = neutral)
    mapping(bytes32 => int256) public reputationScore;

    /// @notice Total report count per target
    mapping(bytes32 => uint256) public reportCount;

    /// @notice All reports (for indexer/dashboard)
    SecurityReport[] public reports;

    /// @notice Report ID counter
    uint256 public nextReportId;

    // ─── Events ──────────────────────────────────────────────────────────────

    event SecurityReportSubmitted(
        uint256 indexed reportId,
        address indexed reporter,
        bytes32 indexed targetId,
        address target,
        ThreatType threatType,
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

    // ─── Errors ──────────────────────────────────────────────────────────────

    error AlreadyReported(bytes32 targetId, address reporter);
    error InvalidSeverity(uint8 severity);
    error InvalidTarget();

    // ─── Core Functions ──────────────────────────────────────────────────────

    /**
     * @notice Submit a security report for a target address
     * @param target The address being reported (wallet or contract)
     * @param threatType Type of threat detected
     * @param evidenceHash Root hash of evidence stored in 0G Storage
     * @param severity Severity score (1-10, where 10 = critical)
     * 
     * @dev Reverts if:
     * - Reporter already reported this target
     * - Severity out of range (1-10)
     * - Target is zero address
     * 
     * Emits: SecurityReportSubmitted, ReputationUpdated
     */
    function submitReport(
        address target,
        ThreatType threatType,
        bytes32 evidenceHash,
        uint8 severity
    ) external {
        // Validation
        if (target == address(0)) revert InvalidTarget();
        if (severity < 1 || severity > 10) revert InvalidSeverity(severity);

        bytes32 targetId = keccak256(abi.encodePacked(target));

        // Anti-double-report check
        if (hasReported[targetId][msg.sender]) {
            revert AlreadyReported(targetId, msg.sender);
        }

        // Mark as reported
        hasReported[targetId][msg.sender] = true;

        // Update reputation (negative score = bad reputation)
        int256 severityImpact = -int256(uint256(severity));
        reputationScore[targetId] += severityImpact;
        reportCount[targetId]++;

        // Store report
        uint256 reportId = nextReportId++;
        reports.push(SecurityReport({
            reporter: msg.sender,
            targetId: targetId,
            threatType: threatType,
            evidenceHash: evidenceHash,
            timestamp: block.timestamp,
            severity: severity
        }));

        // Emit events
        emit SecurityReportSubmitted(
            reportId,
            msg.sender,
            targetId,
            target,
            threatType,
            evidenceHash,
            severity,
            block.timestamp
        );

        emit ReputationUpdated(
            targetId,
            target,
            reputationScore[targetId],
            reportCount[targetId]
        );
    }

    // ─── View Functions ──────────────────────────────────────────────────────

    /**
     * @notice Get reputation data for a target address
     * @param target The address to query
     * @return score Reputation score (negative = bad)
     * @return totalReports Total number of reports
     */
    function getReputation(address target) 
        external 
        view 
        returns (int256 score, uint256 totalReports) 
    {
        bytes32 targetId = keccak256(abi.encodePacked(target));
        return (reputationScore[targetId], reportCount[targetId]);
    }

    /**
     * @notice Check if an address has already reported a target
     * @param target The target address
     * @param reporter The reporter address
     * @return True if reporter has already reported this target
     */
    function hasReportedTarget(address target, address reporter) 
        external 
        view 
        returns (bool) 
    {
        bytes32 targetId = keccak256(abi.encodePacked(target));
        return hasReported[targetId][reporter];
    }

    /**
     * @notice Get a specific report by ID
     * @param reportId The report ID
     * @return The SecurityReport struct
     */
    function getReport(uint256 reportId) 
        external 
        view 
        returns (SecurityReport memory) 
    {
        require(reportId < nextReportId, "Report does not exist");
        return reports[reportId];
    }

    /**
     * @notice Get total number of reports in the system
     * @return Total report count
     */
    function getTotalReports() external view returns (uint256) {
        return nextReportId;
    }

    /**
     * @notice Get risk level based on reputation score
     * @param target The address to check
     * @return riskLevel 0=SAFE, 1=LOW, 2=MEDIUM, 3=HIGH, 4=CRITICAL
     */
    function getRiskLevel(address target) external view returns (uint8 riskLevel) {
        bytes32 targetId = keccak256(abi.encodePacked(target));
        int256 score = reputationScore[targetId];
        uint256 totalReports = reportCount[targetId];

        // No reports = safe
        if (totalReports == 0) return 0;

        // Risk level based on score
        if (score >= -10) return 1;      // LOW: -1 to -10
        if (score >= -30) return 2;      // MEDIUM: -11 to -30
        if (score >= -50) return 3;      // HIGH: -31 to -50
        return 4;                        // CRITICAL: < -50
    }
}
