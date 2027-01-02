---
type: object
cluster: endpoint
universe: live
status: verified
verified_on: 2027-01-01
revision: 46943fa8800a899bfb70fdb2018bc447f613710f
entity: agent/session_guard_windows.go
---

# Session guard

The session guard protects changes involving managed credentials.

## Why this shape

A locked or disconnected session may still depend on the account.

## Shape

A password renewal requires a confirmed journal and the existing local identity. Check sessions before preparation and again immediately before the password change. A busy or uncertain session defers the operation without confirming it. A password renewal does not run account setup or group cleanup.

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
- [agent/rotation_windows.go:247](../../../agent/rotation_windows.go#L247)
- [agent/rotation_windows.go:87](../../../agent/rotation_windows.go#L87)
- [agent/rotation_windows.go:108](../../../agent/rotation_windows.go#L108)
- [agent/rotation_windows.go:235](../../../agent/rotation_windows.go#L235)
