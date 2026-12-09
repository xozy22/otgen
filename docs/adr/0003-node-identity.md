# ADR 0003 — Ed25519 node identity with pairing codes

**Status:** Accepted (2026-12-07)

## Context
PLAN.md §15 proposed mTLS with an internal CA and enrollment tokens.

## Decision
- Each node generates an Ed25519 key pair on first start (`/var/lib/otgen-agent/node.key`). The node ID is derived
  from the public key.
- On every connection the controller sends a random challenge; the node signs it. Only the key that was adopted is
  accepted afterwards (a changed key is rejected with a clear message).
- A 6-digit **pairing code** derived from the public key is shown both on the node console and in the adoption dialog.
  The admin compares them before clicking *Adopt* (UniFi-style).
- The node pins the controller's TLS certificate fingerprint on first successful adoption (trust on first use).
- Capture uploads from nodes are authenticated by signing the capture ID.

## Rationale
Gives the same guarantees as client certificates (only adopted nodes can connect, no shared secrets on disk besides the
node's own key) without a CA, certificate renewal or enrollment tokens — which keeps onboarding to a single click.

## Consequences
+ Zero-configuration onboarding; nothing to copy between machines.
− Revocation = removing the node in the UI (its key is no longer accepted). No CRL needed.
