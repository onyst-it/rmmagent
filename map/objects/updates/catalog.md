---
type: object
cluster: updates
universe: live
status: verified
verified_on: 2027-01-02
revision: 0ef4ad2da7750178b9bc18b3974be0c551f30c88
entity: releases/approved.json
---

# Approved runtime catalog

`approved.json` binds a version to a source commit and per-platform file digests.

## Why this shape

A version in source alone cannot identify the signed runtime bytes.

## Shape

The Go catalog embeds the approval data. The master completion workflow records the new hashes after it verifies the release. The next runtime embeds these approved rollback targets. An explicit ledger change can also trigger the repair workflow.

## Connected to

The publisher reads approved metadata and rollback validation reads the embedded pins. CMS-era GitHub releases also carry a verified public signing receipt. A repair can append only a missing receipt after checking the existing runtime pins; the explicit pre-receipt legacy releases stay unchanged.

## If you change this

- **Hits** Runtime publication, version coverage and downgrade eligibility.
- **Does not hit** An entry alone does not prove a successful client check-in.

## Surfaces

The master build authorizes signing. The completion workflow records verified hashes. Both the release publisher and the next agent use the ledger.

## See

- [releases/approved.json:1](../../../releases/approved.json#L1)
- [releases/catalog.go:9](../../../releases/catalog.go#L9)
- [releases/catalog.go:12](../../../releases/catalog.go#L12)
- [.github/workflows/publish-runtime.yml:5](../../../.github/workflows/publish-runtime.yml#L5)
- [releases/publish.py:53](../../../releases/publish.py#L53)
- [releases/publish.py:194](../../../releases/publish.py#L194)
