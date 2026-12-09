# ADR 0002 — WebSocket + JSON control channel

**Status:** Accepted (2026-12-07)

## Context
PLAN.md §3 proposed gRPC bidirectional streaming over mTLS between nodes and controller.

## Decision
Agents open one outbound WebSocket (`/api/v1/agent/ws`, `wss://` on the appliance) to the controller. Messages are
JSON objects with a `type` discriminator, defined once as Pydantic models in `otgen/core/messages.py` and validated on
both ends (`agent_message_adapter`, `controller_message_adapter`).

## Rationale
- Same port and TLS certificate as the web UI: one firewall rule (TCP 8443) for everything.
- No code generation step; the Pydantic models are the contract and also document it.
- Telemetry volume (per-second aggregates) is far below where protobuf's efficiency matters.

## Consequences
+ Simpler build, easier debugging (messages are readable JSON).
− No schema evolution tooling like protobuf field numbers; mitigated by `PROTOCOL_VERSION` in `Hello` and additive-only
  changes to message models.
