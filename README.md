# SIFIX Contracts

Smart contracts for SIFIX reputation system on 0G Chain.

## Contracts

### SifixReputation.sol

On-chain reputation system that stores threat reports from SIFIX agents.

**Features:**
- Report threats with risk level, transaction hash, and explanation
- Query reputation scores by address
- Community-driven threat intelligence
- Immutable audit trail

**Deployed:**
- 0G Testnet: `0x544a39149d5169E4e1bDf7F8492804224CB70152`

## Setup

```bash
pnpm install
```

## Testing

```bash
pnpm test
```

## Deployment

```bash
# Configure .env
cp .env.example .env

# Deploy to 0G testnet
pnpm hardhat run scripts/deploy.ts --network zerog-testnet
```

## Contract Interface

```solidity
function reportThreat(
    address target,
    uint8 riskLevel,
    string memory txHash,
    string memory explanation
) external

function getReputation(address target) external view returns (
    uint256 totalReports,
    uint256 averageRisk,
    uint256 lastReportTime
)
```

## License

MIT
