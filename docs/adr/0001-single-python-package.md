# ADR 0001 — One Python distribution with sub-packages

**Status:** Accepted (2026-12-07)

## Context
PLAN.md §18 sketched separate packages (`otgen-core`, `otgen-controller`, `otgen-agent`, one package per plugin).

## Decision
A single distribution `otgen` with sub-packages `otgen.core`, `otgen.controller`, `otgen.agent`, `otgen.plugins`,
`otgen.integrations` and `otgen.cli`. Plugins are still discovered through the `otgen.protocols` entry-point group, so
third-party plugin packages remain possible without core changes.

## Consequences
+ One version, one lockfile, one wheel for the controller to serve to nodes for self-update.
+ No cross-package version skew between controller and agent.
− Controller and agent install each other's dependencies (small: a few MB).
