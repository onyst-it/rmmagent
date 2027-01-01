# Change impact for the Tactical RMM endpoint agent

## Inputs

- Working input is the proposed change and the matching row below.
- Reference inputs are `../AGENTS.md` and `../processes/_index.md`.

## Process

1. Open the most relevant row. Read its first card and check its source before expanding to neighbors.
2. Compare **Hits** with **Does not hit**. Check callers in both directions and test the relevant boundary. The last column is a starting point, including suggested cases where UI or integration coverage is needed.

| Change | Cards to open | Focused check |
| --- | --- | --- |
| Change registration or first check-in | [Endpoint registration](../objects/endpoint/registration.md) → [Report endpoint information](../processes/report.md) | Use a mock registration response and an existing identity |
| Report a signed-in user | [Check-in messages](../objects/endpoint/heartbeat.md) → [Report endpoint information](../processes/report.md) | [logged_on_user_windows_test.go](../../agent/logged_on_user_windows_test.go) |
| Change UPS or battery handling | [Battery and UPS report](../objects/endpoint/power.md) → [Report endpoint information](../processes/report.md) | [battery_windows_test.go](../../agent/battery_windows_test.go) |
| Change Windows inventory | [Windows report](../objects/endpoint/overview.md) → [Request a Windows report refresh](../processes/refresh.md) | [asset_write_test.go](../../agent/asset_write_test.go) |
| Plan BitLocker recovery writeback | [Windows report](../objects/endpoint/overview.md) → [Plan automatic BitLocker recovery writeback](../processes/bitlocker-recovery-writeback.md) | [Escrow fixtures](../../agent/escrow_windows_test.go) and the recovery drill in the proposal |
| Change the module contract | [Agent field module](../objects/endpoint/module.md) → [Request a Windows report refresh](../processes/refresh.md) | [asset_write_windows_test.go](../../agent/asset_write_windows_test.go) |
| Change session deferral | [Session guard](../objects/endpoint/guard.md) | [rotation_windows_test.go](../../agent/rotation_windows_test.go) |
| Change policy reporting | [CortenDesk policy loop](../objects/endpoint/policy.md) | Exercise an unassigned policy and retry with mocks |
| Change a runtime or review the automatic fourth component | [Approved runtime catalog](../objects/updates/catalog.md) → [Validate a runtime publication](../processes/publication.md) | [version_test.go](../../version_test.go) and [offline signing tests](../../releases/test_automatic.py) |
| Change rollback eligibility | [Approved runtime catalog](../objects/updates/catalog.md) → [Verify a runtime trial](../processes/trial.md) | [update_github_test.go](../../agent/update_github_test.go) |
| Change startup readiness or restoration | [Recoverable update](../objects/updates/recovery.md) → [Verify a runtime trial](../processes/trial.md) | [update_recovery_test.go](../../agent/update_recovery_test.go) |

## Outputs

A scoped list of files, affected consumers, tests and any unresolved dependencies. Keep private environment-specific paths outside the fork.

## Check

A reviewer can trace the proposed change back to source, name a directly affected consumer and explain one neighboring behavior that should stay unchanged.
