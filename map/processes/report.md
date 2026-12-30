---
type: process
universe: live
status: verified
verified_on: 2026-12-29
revision: 6929fbcf382069ebe62eeb2df159eeea6cb76a46
consumes: [../objects/endpoint/registration.md]
produces: [../objects/endpoint/heartbeat.md, ../objects/endpoint/power.md]
---

# Report endpoint information

## Input → Movement → Output

A registered service and its check-in schedule → The service separates a lightweight hello from user and power data → Version and inventory messages plus a battery submission.

## Why this shape

A delayed power report must not block message publication.

## Steps

1. Use separate timers for hello and agent information. [agent/svc.go:116](../../agent/svc.go#L116)
2. Build the identity and version message for hello. [agent/checkin.go:42](../../agent/checkin.go#L42)
3. Start the asynchronous power report in agent info mode. [agent/checkin.go:53](../../agent/checkin.go#L53)
4. Collect the logged-on user context. [agent/checkin.go:59](../../agent/checkin.go#L59)
5. Publish the requested message. [agent/checkin.go:96](../../agent/checkin.go#L96)
6. Post the independent battery status. [agent/battery.go:32](../../agent/battery.go#L32)

## If you change this

- **Hits** Heartbeat ingestion, user details and power telemetry.
- **Does not hit** A status refresh does not trigger installation.

## Surfaces

Endpoint service, NATS receiver and battery API.

## See

[Endpoint registration](../objects/endpoint/registration.md), [Check-in messages](../objects/endpoint/heartbeat.md), [Battery and UPS report](../objects/endpoint/power.md)

Start at [agent/svc.go:116](../../agent/svc.go#L116).
