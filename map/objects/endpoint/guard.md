---
type: object
cluster: endpoint
universe: live
status: verified
verified_on: 2027-01-01
revision: 22124f5b51e44688ec45a47b7f27d69ae8c2a6a0
entity: agent/session_guard_windows.go
---

# Session guard

The session guard protects changes involving managed credentials.

## Why this shape

A locked or disconnected session may still depend on the account.

## Shape

Initial setup checks the local identity and session state again before the password step. Only that step receives the generated password. After setup, Windows must report an eligible local account with direct administrator membership. The agent records its verified security identifier before acknowledging success. A missing or changed identity cannot satisfy a previously recorded identifier. Interrupted setup can require review if the account changed before the agent saved its receipt.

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
- [agent/admin_enrollment_windows.go:57](../../../agent/admin_enrollment_windows.go#L57)
- [agent/admin_enrollment_windows.go:61](../../../agent/admin_enrollment_windows.go#L61)
- [agent/admin_rotation_windows.go:90](../../../agent/admin_rotation_windows.go#L90)
- [agent/admin_rotation_windows.go:113](../../../agent/admin_rotation_windows.go#L113)
- [agent/admin_rotation_windows.go:118](../../../agent/admin_rotation_windows.go#L118)
- [agent/rotation_windows.go:257](../../../agent/rotation_windows.go#L257)
- [agent/rotation_windows.go:87](../../../agent/rotation_windows.go#L87)
- [agent/rotation_windows.go:108](../../../agent/rotation_windows.go#L108)
- [agent/rotation_windows.go:245](../../../agent/rotation_windows.go#L245)
