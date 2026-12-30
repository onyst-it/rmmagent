---
type: object
cluster: updates
universe: live
status: verified
verified_on: 2026-12-29
revision: 6929fbcf382069ebe62eeb2df159eeea6cb76a46
entity: agent/update_recovery.go
---

# Recoverable update

An `updateTransaction` tracks a candidate until the service is ready or restored.

## Why this shape

Starting a process alone does not prove it can communicate with the server.

## Shape

A staged update has a trial phase, readiness evidence and a restore path. The worker checks the candidate and starts the service.

## Connected to

The RPC handler requests work. The trial runtime records readiness for the supervisor.

## If you change this

- **Hits** Artifact validation, health checks and prior-runtime restoration.
- **Does not hit** The supervisor cannot assign an endpoint to an update group.

## Surfaces

Native service and update worker. Verify with simulated failures.

## See

- [agent/update_recovery.go:34](../../../agent/update_recovery.go#L34)
- [agent/update_recovery.go:87](../../../agent/update_recovery.go#L87)
- [agent/update_recovery.go:329](../../../agent/update_recovery.go#L329)
- [agent/update_recovery.go:382](../../../agent/update_recovery.go#L382)
- [agent/update_recovery.go:470](../../../agent/update_recovery.go#L470)
