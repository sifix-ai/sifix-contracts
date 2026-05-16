# SIFIX Contracts

Smart contracts for SIFIX on-chain reporting, reputation, and transparent security state on 0G Chain.

## Contracts

### SifixReputation.sol

On-chain reputation system that stores threat reports from SIFIX agents.

**Features:**
- Report threats with risk level, transaction hash, and explanation
- Query reputation scores by address
- Community-driven threat intelligence
- Immutable audit trail

**Deployed:**
- 0G Galileo Testnet: `0xBBa8b030D80113e50271a2bbEeDBE109D9f1C42e`
- Deploy tx: `0x58114b276669a212783433453e6d7491c4ceb06d187dca9064fd0400e87a3473` (contract creation, no report events)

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

# Production deploy workflow (preferred)
forge create src/SifixReputation.sol:SifixReputation \
  --rpc-url https://evmrpc-testnet.0g.ai \
  --private-key $PRIVATE_KEY

# Legacy repo script still present
npm run deploy:testnet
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
