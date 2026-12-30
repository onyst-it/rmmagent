---
type: process
universe: live
status: verified
verified_on: 2026-12-29
revision: 6929fbcf382069ebe62eeb2df159eeea6cb76a46
consumes: [../objects/updates/catalog.md, ../objects/updates/recovery.md]
produces: [../objects/updates/recovery.md, ../objects/endpoint/heartbeat.md]
---

# Verify a runtime trial

## Input → Movement → Output

An authorized candidate request → The supervisor stages the candidate and requires readiness evidence → A confirmed runtime or a restoration attempt.

## Why this shape

A failed candidate must leave a path to the previous working version.

## Steps

1. Check authorization before accepting an update. [agent/rpc.go:829](../../agent/rpc.go#L829)
2. Stage a recoverable transaction. [agent/update_recovery.go:87](../../agent/update_recovery.go#L87)
3. Run the transaction under the update supervisor. [agent/update_recovery.go:329](../../agent/update_recovery.go#L329)
4. Require a matching trial and connected messaging before recording readiness. [agent/update_recovery.go:470](../../agent/update_recovery.go#L470)
5. Evaluate candidate health and route failures to restoration. [agent/update_recovery.go:368](../../agent/update_recovery.go#L368)
6. Restore the prior runtime on the recovery path. [agent/update_recovery.go:382](../../agent/update_recovery.go#L382)

## If you change this

- **Hits** Version comparison, trial readiness and rollback fixtures.
- **Does not hit** This flow does not write publication approvals.

## Surfaces

RPC handler, update worker and candidate service.

## See

[Approved runtime catalog](../objects/updates/catalog.md), [Recoverable update](../objects/updates/recovery.md), [Check-in messages](../objects/endpoint/heartbeat.md)

Start at [agent/rpc.go:829](../../agent/rpc.go#L829).
