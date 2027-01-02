---
type: process
universe: live
status: verified
verified_on: 2027-01-02
revision: 312afabc9ad1d71fb99cbfd45f9e94a10cc80336
consumes: [../objects/endpoint/module.md]
produces: [../objects/endpoint/overview.md]
---

# Request a Windows report refresh

## Input → Movement → Output

A supported module request → The native interface routes a refresh separately from a field edit → A report submission to the Windows Overview endpoint.

## Why this shape

The transport must preserve the distinction between reporting and changing fields.

## Steps

1. The module defines a dedicated refresh operation. [agent/powershell/ONYST.TRMM.psm1:176](../../agent/powershell/ONYST.TRMM.psm1#L176)
2. Dispatch the native field transport. [main.go:63](../../main.go#L63)
3. Supply Windows sources to the shared implementation. [agent/asset_write_windows.go:22](../../agent/asset_write_windows.go#L22)
4. Select the Windows report endpoint for a refresh. [agent/asset_write.go:71](../../agent/asset_write.go#L71)
5. Build the report using the native source. [agent/overview_windows.go:66](../../agent/overview_windows.go#L66)

## If you change this

- **Hits** Module command tests and report routing.
- **Does not hit** No generic permission to write a protected value is implied.

## Surfaces

Module, native adapter and report API.

## See

[Agent field module](../objects/endpoint/module.md), [Windows report](../objects/endpoint/overview.md)

Start at [agent/powershell/ONYST.TRMM.psm1:176](../../agent/powershell/ONYST.TRMM.psm1#L176).
