---
type: process
universe: ghost
status: verified
verified_on: 2027-01-01
revision: 3e0047e3df8e4601fa3a028401cff37b836af1a6
consumes: [../objects/endpoint/registration.md, ../objects/endpoint/overview.md]
produces: [../objects/endpoint/overview.md]
---

# Plan automatic BitLocker recovery writeback

**Engineering proposal.** The source references describe the verified starting point. The complete workflow is still unimplemented. The map classifies it as a ghost because no component in this agent supplies new encrypted recovery records on its own.

## Input → Movement → Output

An enrolled Windows device, current volume inventory and signed, encrypted recovery records from an approved provider → TRMM validates the device, client and volume bindings and commits eligible records → Overview shows current coverage, missing records and the last successful write.

## Why this shape

An operator should be able to tell whether every drive on a machine is recoverable before a user gets locked out. This applies to existing and newly registered Windows workstations and servers, including standalone workgroup PCs. Inventory and coverage checks should start without a device-specific exception, a manual refresh, a scheduled script or an interactive desktop session.

The intended cadence is once per hour and promptly after an overdue device comes online. A successful check-in, an encrypted disk, a recovery protector ID, a stored recovery record and a successful recovery test are five different facts. Keep them separate in the database and UI.

### Current boundary

| Component | What exists today | Work remaining |
| --- | --- | --- |
| Windows agent | Reports volume and protector metadata and can relay independently signed, sealed records. | Confirm an approved source is available for each customer environment. Distinguish an unavailable provider from an empty result. |
| TRMM backend | Checks signer and client bindings and stores protected records in the Windows Overview database row. | Report per-record outcomes, make retries unambiguous and distinguish current coverage from history. |
| Dashboard | Shows per-volume coverage and supports manual entry. | Keep the manual path, show stale or partial coverage and distinguish missing records from lack of access. |

**Open dependency for standalone PCs.** Select a managed escrow provider that supports the actual Windows editions and workgroup configurations in use. Require encryption before records leave the endpoint, an authenticated source, documented recovery procedures and a tested key-custody plan. The existing adapter consumes sealed records. It cannot supply them. Where the provider is unavailable, continue reporting inventory, show the gap and preserve manual entry.

## Steps

1. **Establish the baseline.** Follow [endpoint registration](../objects/endpoint/registration.md) and the [Windows report](../objects/endpoint/overview.md). Trace the Windows service loop in [agent/svc.go:109](../../agent/svc.go#L109). Build synthetic fixtures for an existing asset and a new registration. Confirm the service produces inventory with no provider present. Record inventory time and record-receipt time independently.

2. **Define the unit of coverage.** Review [agent/volumes_windows.go:123](../../agent/volumes_windows.go#L123). Treat each current numerical recovery protector on each volume as a separate item. Use the server-resolved client, the authenticated device identity, stable volume ID and protector ID for matching. A drive letter is a display label. Keep an unlettered volume visible. An unknown protector list is different from a known empty list.

3. **Specify the approved provider contract.** Start with the existing verification boundary in [agent/escrow_windows.go:42](../../agent/escrow_windows.go#L42). Accept only signed, already-encrypted records from the authorized provider. Test with an inert fixture provider first. Define distinct outcomes for unavailable source, stale inventory, no matching records, untrusted source and invalid record. Keep plaintext, private keys and recovery codes out of generic fields, logs, shell arguments, test snapshots and the normal inventory response.

4. **Reuse the Windows reporting loop.** Review [agent/overview_windows.go:72](../../agent/overview_windows.go#L72). It already waits an hour after success and five minutes after transport failure. Add an overdue check after reconnect if the last successful synchronization is older than an hour. Coalesce startup, reconnect, scheduled and manual triggers so only one run is active. A missing provider must not block the rest of the Windows report. Keep retries bounded and stagger reconnects.

5. **Define the batch and failure behavior.** Follow [agent/escrow_windows.go:99](../../agent/escrow_windows.go#L99) and the [backend report handler](https://github.com/onyst-it/tacticalrmm/blob/28e1cf6bd2688da2a9fac55b3b47c03888ef95bc/api/tacticalrmm/apiv3/windows_overview.py#L65). Use the existing protected record collection, with one item for each matched volume and protector. Keep inventory independent of record acceptance. Give each item a result that can be retried without duplicating successful writes. An HTTP success alone cannot establish coverage.

6. **Make the database write idempotent.** Use the stable identity rules from [agent/escrow_windows_test.go:12](../../agent/escrow_windows_test.go#L12). Review [WindowsOverview](https://github.com/onyst-it/tacticalrmm/blob/28e1cf6bd2688da2a9fac55b3b47c03888ef95bc/api/tacticalrmm/agents/models.py#L1332) and [the existing merge logic](https://github.com/onyst-it/tacticalrmm/blob/28e1cf6bd2688da2a9fac55b3b47c03888ef95bc/api/tacticalrmm/apiv3/escrow_records.py#L57). Lock the target row and check current client ownership at commit time. Preserve an identical replay. Flag conflicting data without overwriting the earlier copy. Keep old protectors and missing drives as history. Never count a prior client's records against current coverage. Return success only after commit.

7. **Handle disconnects and restores.** Use [agent/overview_windows.go:75](../../agent/overview_windows.go#L75) as the transport boundary. Simulate a drop before commit and a lost response after commit. Repeat the same submission and verify the same final collection. A retry must not replace a newer record, refresh the original receipt time or require an operator to re-enter a key. Never queue plaintext. If local encrypted retry state is unavailable, reconcile through the approved provider on the next check.

8. **Keep viewing separate from collection.** Start with the report composition in [agent/overview_windows.go:66](../../agent/overview_windows.go#L66) and [dashboard coverage calculation](https://github.com/onyst-it/tacticalrmm-web/blob/079451e51b536bbd93fbd87f9c79d6d919fb5baf/src/utils/recoveryCoverage.js#L9). Apply **View BitLocker Recovery Keys** independently of **View Local Admin Password**. Superusers inherit both role permissions. Preserve verified sessions, client and site boundaries, a masked default, short display lifetime and an audit event for each explicit request. Record actor, target, time, type and outcome only. Keep manual entry under separate write authority. An ignored BitLocker alert must not suppress inventory or erase a protected record.

9. **Test before promotion.** Begin with [agent/escrow_windows_test.go:25](../../agent/escrow_windows_test.go#L25) and extend the matrix below with synthetic records. Run agent, backend and dashboard checks independently. Perform a recovery drill on an isolated disposable Windows volume using a test-only provider and a restored copy of the test database. Keep the evidence to outcomes and timestamps. An encrypted row in a backup is useful only if the authorized recovery procedure also survives a restore.

10. **Roll out and roll back independently.** Review the [runtime publication process](publication.md) and the current service entry point in [agent/svc.go:109](../../agent/svc.go#L109). Deliver backward-compatible server support first. Pilot with test devices, compare coverage before expanding and stop on any cross-client match, missing audit, conflicting replacement or failed recovery drill. Rollback should pause new provider writes while retaining inventory, manual entry, historical records and existing recovery access. Never delete records to clear an error.

## Acceptance matrix

| Scenario | Required evidence |
| --- | --- |
| Existing Windows endpoint and newly enrolled workgroup PC | Inventory appears automatically. An unavailable source is visible even when no key is stored. |
| C: has one recovery protector and D: has two | Three separate matches. With one missing, show which drive is incomplete and retain the other two. |
| Drive letter changes or a volume has no drive letter | Coverage follows volume and protector identity. A reused letter cannot inherit a record. |
| Protector replaced or removable disk absent | Historical records survive. Only current protectors count toward current coverage. |
| Unsupported provider or no matching signed records | Continue inventory and manual entry. Show source unavailable or no matches as appropriate. |
| Stale report, invalid signature or wrong device, volume or client | No false coverage. Prior valid data survives. No sensitive values appear in diagnostics. |
| Device offline for several intervals or duplicate retry | One overdue run on return. No duplicate rows or false success times. |
| Concurrent manual entry and provider write | No lost update. Conflicts are visible and preserve the earlier record. |
| Password-only role, recovery-only role, both, neither and superuser | Independent access checks, correct client scope and audit outcomes. An expired session cannot reveal anything. |
| Database restore and separate recovery of key custody | The isolated test volume can be recovered. Record the test date and result without recovery material. |

## If you change this

- **Hits** Windows reporting, provider trust, backend data retention, access auditing, coverage labels and recovery runbooks.
- **Does not hit** Local admin password rotation, remote control, enrollment credentials or disk encryption configuration. Writeback must never enable or disable encryption, change protectors or silently alter a customer's recovery policy.

## Surfaces

The agent owns inventory and report timing. The approved provider owns sealed record production. The backend owns authentication, validation, durable storage and audit. The dashboard owns coverage and explicit operator actions. The recovery operator owns the isolated restore drill.

## See

- [Request a Windows report refresh](refresh.md)
- [Native Windows inventory](../../agent/volumes_windows.go#L160)
- [Protected writeback contract](https://github.com/onyst-it/tacticalrmm/blob/28e1cf6bd2688da2a9fac55b3b47c03888ef95bc/docs/onyst-powershell-writeback.md#protected-overview-fields)
- [Backend replay and rollback fixtures](https://github.com/onyst-it/tacticalrmm/blob/28e1cf6bd2688da2a9fac55b3b47c03888ef95bc/api/tacticalrmm/apiv3/tests/test_asset_fields.py#L279)
