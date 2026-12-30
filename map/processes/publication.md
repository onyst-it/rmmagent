---
type: process
universe: live
status: verified
verified_on: 2026-12-29
revision: 66482c32403cb9a97a8783d649e133d36ff802a4
consumes: [../objects/updates/catalog.md]
produces: [../objects/updates/catalog.md]
---

# Validate a runtime publication

## Input → Movement → Output

A successful master build with a fresh version or an explicit catalog change → The release workflow compares supplied artifacts with approved source and digests → A versioned runtime release for eligible records.

## Why this shape

Merging a new version to master grants production approval. The site verifies the successful CI run before signing.

## Steps

1. Review the approval catalog and publisher on master. [.github/workflows/publish-runtime.yml:5](../../.github/workflows/publish-runtime.yml#L5)
2. Invoke the publication workflow entry point. [.github/workflows/publish-runtime.yml:22](../../.github/workflows/publish-runtime.yml#L22)
3. Validate the version and source reference. [releases/publish.py:23](../../releases/publish.py#L23)
4. Check tag identity, resume missing releases and skip completed publications. [releases/publish.py:29](../../releases/publish.py#L29)
5. Require a matching artifact digest before publication. [releases/publish.py:53](../../releases/publish.py#L53)

6. Bind site signing to the successful push. [ops/signing/prepare.py:74](../../ops/signing/prepare.py#L74)
7. Verify the site signature before publishing. [releases/automatic.py:39](../../releases/automatic.py#L39)
8. Follow the completion trigger. [.github/workflows/automatic.yml:3](../../.github/workflows/automatic.yml#L3)

## If you change this

- **Hits** Catalog metadata, release tag identity and asset selection.
- **Does not hit** The existing enrollment and rollback rules are unchanged.

## Surfaces

The master CI build, site signer, GitHub release and catalog verifier. Inspect the workflow without publishing.

## See

[Approved runtime catalog](../objects/updates/catalog.md)

Start at [.github/workflows/publish-runtime.yml:5](../../.github/workflows/publish-runtime.yml#L5).
