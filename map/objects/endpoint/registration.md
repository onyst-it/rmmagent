---
type: object
cluster: endpoint
universe: live
status: verified
verified_on: 2027-01-01
revision: 1874e4692a9d980b3f6226144c7126058afacb40
entity: main.go
---

# Endpoint registration

`Agent.Install` establishes endpoint identity before the first check-in.

## Why this shape

The backend must recognize a new endpoint before service telemetry becomes useful.

## Shape

The installer validates the installation context, submits registration, writes local configuration and initiates check-in.

## Connected to

The endpoint ID belongs to TRMM. The optional Mesh association has its own identity.

## If you change this

- **Hits** Registration payload, local configuration and initial check-in.
- **Does not hit** Registration is separate from replacing an existing runtime.

## Surfaces

Installer and registration API. Exercise with mocks only.

## See

- [main.go:168](../../../main.go#L168)
- [agent/install.go:56](../../../agent/install.go#L56)
- [agent/install.go:235](../../../agent/install.go#L235)
- [agent/install.go:249](../../../agent/install.go#L249)
- [agent/install.go:260](../../../agent/install.go#L260)
