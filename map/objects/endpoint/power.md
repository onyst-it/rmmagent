---
type: object
cluster: endpoint
universe: live
status: verified
verified_on: 2026-12-29
revision: 6929fbcf382069ebe62eeb2df159eeea6cb76a46
entity: agent/battery.go
---

# Battery and UPS report

`batteryStatus` is shared across platform-specific readers.

## Why this shape

A USB UPS and a laptop battery need distinct treatment even when the OS exposes similar values.

## Shape

Windows tries the UPS reader first. Linux uses sysfs and macOS parses platform output. The report travels via a separate API request.

## Connected to

Agent info schedules reporting. The dashboard reads stored state.

## If you change this

- **Hits** Battery fields, percent handling and power source display.
- **Does not hit** This code cannot change the dashboard polling interval.

## Surfaces

Platform readers supply the agent reporting API.

## See

- [agent/battery.go:3](../../../agent/battery.go#L3)
- [agent/battery_windows.go:20](../../../agent/battery_windows.go#L20)
- [agent/battery_ups_windows.go:163](../../../agent/battery_ups_windows.go#L163)
- [agent/battery_linux.go:22](../../../agent/battery_linux.go#L22)
- [agent/battery_darwin.go:24](../../../agent/battery_darwin.go#L24)
- [agent/battery.go:32](../../../agent/battery.go#L32)
