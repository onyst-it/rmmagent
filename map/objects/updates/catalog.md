---
type: object
cluster: updates
universe: live
status: verified
verified_on: 2026-12-29
revision: 66482c32403cb9a97a8783d649e133d36ff802a4
entity: releases/approved.json
---

# Approved runtime catalog

`approved.json` binds a version to a source commit and per-platform file digests.

## Why this shape

A version in source alone cannot identify the signed runtime bytes.

## Shape

The Go catalog embeds the approval data. The publication workflow listens for catalog changes and checks the listed digests.

## Connected to

The publisher reads approved metadata and rollback validation reads the embedded pins.

## If you change this

- **Hits** Runtime publication, version coverage and downgrade eligibility.
- **Does not hit** Editing the source version alone does not authorize publication.

## Surfaces

The master build authorizes signing. The completion workflow records verified hashes. Both the release publisher and the next agent use the ledger.

## See

- [releases/approved.json:1](../../../releases/approved.json#L1)
- [releases/catalog.go:9](../../../releases/catalog.go#L9)
- [releases/catalog.go:12](../../../releases/catalog.go#L12)
- [.github/workflows/publish-runtime.yml:5](../../../.github/workflows/publish-runtime.yml#L5)
- [releases/publish.py:53](../../../releases/publish.py#L53)
