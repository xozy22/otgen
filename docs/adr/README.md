# Architecture Decision Records

Significant decisions, especially where the implementation deviates from [PLAN.md](../PLAN.md).

| ADR | Title | Status |
|-----|-------|--------|
| [0001](0001-single-python-package.md) | One Python distribution with sub-packages instead of a multi-package monorepo | Accepted |
| [0002](0002-control-channel.md) | WebSocket + JSON control channel instead of gRPC | Accepted |
| [0003](0003-node-identity.md) | Ed25519 node identity with pairing codes instead of an internal CA (mTLS) | Accepted |
| [0004](0004-database.md) | SQLite by default, PostgreSQL/TimescaleDB optional | Accepted |
| [0005](0005-endpoint-execution.md) | Endpoint threads with `setns`, worker processes for large runs | Accepted |
| [0006](0006-own-protocol-stacks.md) | Own lightweight protocol implementations instead of third-party stacks | Accepted |
