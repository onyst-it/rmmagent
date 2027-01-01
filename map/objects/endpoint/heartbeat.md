---
type: object
cluster: endpoint
universe: live
status: verified
verified_on: 2026-12-29
revision: 3e0047e3df8e4601fa3a028401cff37b836af1a6
entity: agent/svc.go
---

# Check-in messages

`NatsMessage` distinguishes hello from agent inventory.

## Why this shape

A frequent version heartbeat and richer device information have separate schedules.

## Shape

Hello contains agent identity and version. Agent info starts a battery report and collects user details before publishing.

## Connected to

The service owns tickers. The backend NATS receiver consumes the messages.

## If you change this

- **Hits** Online status, reported version and user display.
- **Does not hit** An individual hello does not refresh all inventory.

## Surfaces

The service publishes. The backend routes by message mode.

## See

- [agent/svc.go:117](../../../agent/svc.go#L117)
- [agent/checkin.go:42](../../../agent/checkin.go#L42)
- [agent/checkin.go:52](../../../agent/checkin.go#L52)
- [agent/checkin.go:59](../../../agent/checkin.go#L59)
- [agent/checkin.go:96](../../../agent/checkin.go#L96)
