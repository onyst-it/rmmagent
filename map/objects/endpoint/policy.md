---
type: object
cluster: endpoint
universe: live
status: verified
verified_on: 2026-12-29
revision: 3e0047e3df8e4601fa3a028401cff37b836af1a6
entity: agent/svc.go
---

# CortenDesk policy loop

`runCortenDeskPolicy` evaluates a server-supplied Windows policy.

## Why this shape

A policy revision lets the service report outcomes and pace retries.

## Shape

The loop fetches a policy, evaluates it and reports state against the revision.

## Connected to

The backend decides assignment. The endpoint reports the outcome.

## If you change this

- **Hits** Policy compatibility, retry timing and status reporting.
- **Does not hit** The agent cannot assign an automation policy to a client.

## Surfaces

Windows service and policy endpoint.

## See

- [agent/svc.go:108](../../../agent/svc.go#L108)
- [agent/cortendesk_policy_windows.go:43](../../../agent/cortendesk_policy_windows.go#L43)
- [agent/cortendesk_policy_windows.go:52](../../../agent/cortendesk_policy_windows.go#L52)
- [agent/cortendesk_policy_windows.go:62](../../../agent/cortendesk_policy_windows.go#L62)
- [agent/cortendesk_policy_windows.go:68](../../../agent/cortendesk_policy_windows.go#L68)
