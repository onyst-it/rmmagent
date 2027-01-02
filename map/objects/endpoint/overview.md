---
type: object
cluster: endpoint
universe: live
status: verified
verified_on: 2027-01-01
revision: 95d399c99cc556a7125cf88d08420491bbca6928
entity: agent/svc.go
---

# Windows report

`runWindowsOverview` sends a device report on a separate service loop.

## Why this shape

Full Windows inventory is more expensive than a hello.

## Shape

The Windows service assembles the report and posts it to `/api/v3/windows-overview/`. It waits one hour after a successful response or five minutes after a transport error or an unsuccessful response.

The hourly report refreshes inventory. The service sends no scheduled password write request. Initial enrollment and the deadline after an audited reveal are separate backend decisions.

## Connected to

The [module refresh](../../processes/refresh.md) requests the same report on demand. The current adapter can attach existing sealed records supplied by an approved provider. A device can report volume inventory successfully while still missing recovery records.

The [automatic writeback proposal](../../processes/bitlocker-recovery-writeback.md) is marked `ghost`. Its verification covers the source references and design assumptions. The agent still depends on an external provider for new sealed records.

## If you change this

- **Hits** Report cadence, status data and per-volume coverage.
- **Does not hit** Successful telemetry delivery alone does not prove usable recovery records.

## Surfaces

Windows service and reporting API.

## See

- [agent/svc.go:109](../../../agent/svc.go#L109)
- [agent/overview_windows.go:66](../../../agent/overview_windows.go#L66)
- [agent/overview_windows.go:68](../../../agent/overview_windows.go#L68)
- [agent/escrow_windows.go:99](../../../agent/escrow_windows.go#L99)
- [agent/overview_windows.go:72](../../../agent/overview_windows.go#L72)
- [agent/overview_windows.go:75](../../../agent/overview_windows.go#L75)
- [agent/overview_windows.go:76](../../../agent/overview_windows.go#L76)
- [agent/overview_windows.go:78](../../../agent/overview_windows.go#L78)
