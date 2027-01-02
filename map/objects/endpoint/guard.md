---
type: object
cluster: endpoint
universe: live
status: verified
verified_on: 2027-01-02
revision: 312afabc9ad1d71fb99cbfd45f9e94a10cc80336
entity: agent/session_guard_windows.go
---

# Session guard

The session guard protects changes involving managed credentials.

## Why this shape

A locked or disconnected session may still depend on the account.

## Shape

Initial setup checks the local identity and session state again before the password step. Only that step receives the generated password. After setup, Windows must report an eligible local account with direct administrator membership. The setup commands explicitly signal normal completion after intentionally ignored cleanup errors. Critical errors still stop before that completion statement. New password candidates retain fourteen alphanumeric characters and include uppercase, lowercase and digits.

An interrupted first setup can resume the same prepared operation after the fixed local account appears. The operation, client binding, recipient and grant must match. The agent durably pins the verified account identity before further account operations. An applied receipt with the same identity can be recovered without changing the password again. Known identities remain strict, and renewals cannot take this first-setup recovery path. Prepare and apply retries persist their receipts before acknowledging them.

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
- [agent/admin_enrollment_windows.go:64](../../../agent/admin_enrollment_windows.go#L64)
- [agent/admin_enrollment_windows.go:74](../../../agent/admin_enrollment_windows.go#L74)
- [agent/admin_enrollment_windows.go:86](../../../agent/admin_enrollment_windows.go#L86)
- [agent/admin_rotation_windows.go:103](../../../agent/admin_rotation_windows.go#L103)
- [agent/admin_rotation_windows.go:119](../../../agent/admin_rotation_windows.go#L119)
- [agent/rotation_windows.go:131](../../../agent/rotation_windows.go#L131)
- [agent/rotation_windows.go:277](../../../agent/rotation_windows.go#L277)
- [agent/rotation_windows.go:87](../../../agent/rotation_windows.go#L87)
- [agent/rotation_windows.go:108](../../../agent/rotation_windows.go#L108)
- [agent/rotation_windows.go:265](../../../agent/rotation_windows.go#L265)
