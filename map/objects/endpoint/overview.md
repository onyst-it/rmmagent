---
type: object
cluster: endpoint
universe: live
status: verified
verified_on: 2026-12-29
revision: 6929fbcf382069ebe62eeb2df159eeea6cb76a46
entity: agent/svc.go
---

# Windows report

`runWindowsOverview` sends a device report on a separate service loop.

## Why this shape

Full Windows inventory is more expensive than a hello.

## Shape

The reporter assembles the report and posts it. Success sleeps for an hour. Failure retries sooner.

## Connected to

The Windows report also has a native refresh path through the module transport.

## If you change this

- **Hits** Report cadence, status data and per-volume coverage.
- **Does not hit** Successful telemetry delivery alone does not prove usable recovery records.

## Surfaces

Windows service and reporting API.

## See

- [agent/svc.go:109](../../../agent/svc.go#L109)
- [agent/overview_windows.go:66](../../../agent/overview_windows.go#L66)
- [agent/overview_windows.go:72](../../../agent/overview_windows.go#L72)
- [agent/overview_windows.go:75](../../../agent/overview_windows.go#L75)
- [agent/overview_windows.go:77](../../../agent/overview_windows.go#L77)
