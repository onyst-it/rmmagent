# Tactical RMM endpoint agent system map

An agent ID identifies an endpoint. A Mesh node ID identifies its remote-control peer. Merging to master approves release automation. Trace the [publication](processes/publication.md), verified hashes and actual endpoint check-in separately.

| Question | Open |
| --- | --- |
| Enrollment, telemetry and Windows integrations | [endpoint](objects/endpoint/_index.md) |
| Runtime approval and recovery | [updates](objects/updates/_index.md) |
| Where does Windows Overview data go? | [Scheduled report](objects/endpoint/overview.md) → [backend validation](https://github.com/onyst-it/tacticalrmm/blob/master/map/processes/report.md) → [dashboard coverage](https://github.com/onyst-it/tacticalrmm-web/blob/master/map/objects/fleet/overview.md) |
| Which recovery features are planned? | [Automatic writeback proposal](processes/bitlocker-recovery-writeback.md) and the [current refresh operation](processes/refresh.md) |
| Why can a credential change wait? | [Endpoint session checks](objects/endpoint/guard.md) → [server confirmation and retry](https://github.com/onyst-it/tacticalrmm/blob/master/map/objects/inventory/rotation.md) |
| How does a release reach a device? | [Publication](processes/publication.md) → [version selection](https://github.com/onyst-it/tacticalrmm/blob/master/map/objects/delivery/updates.md) → [runtime trial](processes/trial.md) |
| How does data move? | [Processes](processes/_index.md) |
| What changes with it? | [Impact routes](effects/CONTEXT.md) |
| What is verified? | [Map check](check.md) and the revision on the relevant card |
| How do I extend this? | [Map contract](CONTEXT.md) and [schema](_meta/schema.md) |

Start with one card, then follow its source link. For example, open [Endpoint registration](objects/endpoint/registration.md). [Repository instructions](../AGENTS.md) cover code changes.
