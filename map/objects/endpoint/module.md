---
type: object
cluster: endpoint
universe: live
status: verified
verified_on: 2026-12-29
revision: 6929fbcf382069ebe62eeb2df159eeea6cb76a46
entity: agent/asset_write_windows.go
---

# Agent field module

`ONYST.TRMM.psm1` exposes the Windows field interface backed by native transport.

## Why this shape

Module load, native transport and API authorization are independent checks.

## Shape

The Windows build embeds the module. The CLI dispatches asset-write. Other operating systems return an unsupported result.

## Connected to

The module sends structured operations. The backend validates field permissions.

## If you change this

- **Hits** Module packaging, command schema and synthetic transport fixtures.
- **Does not hit** A successful build cannot establish successful module import on a managed device.

## Surfaces

Windows PowerShell callers and the local agent. Use isolated fixtures.

## See

- [agent/asset_write_windows.go:16](../../../agent/asset_write_windows.go#L16)
- [agent/asset_write_windows.go:64](../../../agent/asset_write_windows.go#L64)
- [agent/powershell/ONYST.TRMM.psm1:189](../../../agent/powershell/ONYST.TRMM.psm1#L189)
- [main.go:63](../../../main.go#L63)
- [agent/asset_write.go:33](../../../agent/asset_write.go#L33)
- [agent/asset_write_other.go:7](../../../agent/asset_write_other.go#L7)
