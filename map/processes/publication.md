---
type: process
universe: live
status: verified
verified_on: 2026-12-29
revision: 6929fbcf382069ebe62eeb2df159eeea6cb76a46
consumes: [../objects/updates/catalog.md]
produces: [../objects/updates/catalog.md]
---

# Validate a runtime publication

## Input → Movement → Output

An approved catalog change → The release workflow compares supplied artifacts with approved source and digests → A versioned runtime release for eligible records.

## Why this shape

Release approval is distinct from the CI build matrix.

## Steps

1. Restrict publication to the approval catalog on master. [.github/workflows/publish-runtime.yml:5](../../.github/workflows/publish-runtime.yml#L5)
2. Invoke the publication workflow entry point. [.github/workflows/publish-runtime.yml:22](../../.github/workflows/publish-runtime.yml#L22)
3. Validate the version and source reference. [releases/publish.py:23](../../releases/publish.py#L23)
4. Check existing tag identity and skip completed publications. [releases/publish.py:29](../../releases/publish.py#L29)
5. Require a matching artifact digest before publication. [releases/publish.py:46](../../releases/publish.py#L46)

## If you change this

- **Hits** Catalog metadata, release tag identity and asset selection.
- **Does not hit** The workflow does not automatically sign new binaries or enroll devices.

## Surfaces

Release reviewers and GitHub Actions. Inspect the workflow without publishing.

## See

[Approved runtime catalog](../objects/updates/catalog.md)

Start at [.github/workflows/publish-runtime.yml:5](../../.github/workflows/publish-runtime.yml#L5).
