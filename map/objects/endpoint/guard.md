---
type: object
cluster: endpoint
universe: live
status: verified
verified_on: 2027-01-01
revision: 3e0047e3df8e4601fa3a028401cff37b836af1a6
entity: agent/session_guard_windows.go
---

# Session guard

The session guard protects changes involving managed credentials.

## Why this shape

A locked or disconnected session may still depend on the account.

## Shape

The guard checks session state and the rotation state machine handles pending work. Verify uncertain session cases with fixtures.

## Connected to

Separate from module loading and telemetry.

## If you change this

- **Hits** Deferral, retries and confirmation tests.
- **Does not hit** A deferred change cannot count as a completed rotation.

## Surfaces

The native state machine consumes session checks. Keep credentials out of examples.

## See

- [agent/session_guard_windows.go:15](../../../agent/session_guard_windows.go#L15)
- [agent/session_guard_windows.go:25](../../../agent/session_guard_windows.go#L25)
- [agent/session_guard_windows.go:52](../../../agent/session_guard_windows.go#L52)
- [agent/rotation_windows.go:173](../../../agent/rotation_windows.go#L173)
