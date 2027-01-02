---
type: process
universe: live
status: verified
verified_on: 2027-01-02
revision: 0ef4ad2da7750178b9bc18b3974be0c551f30c88
consumes: [../objects/updates/catalog.md]
produces: [../objects/updates/catalog.md]
---

# Validate a runtime publication

## Input → Movement → Output

A successful master build with changed runtime inputs or an explicit catalog change → The release workflow compares supplied artifacts with approved source and digests → A versioned runtime release for eligible records.

## Why this shape

A master push grants release approval. When runtime inputs change without a version bump, the bot increments the fourth component and requests a fresh build at the new SHA. Documentation and ledger changes alone keep the current version. The site checks the completed build before signing.

## Steps

1. Run the Windows enrollment, rotation, session deferral and recovery tests, then build the master revision. Before uploading, validate the final Windows numeric versions, version strings and embedded manifest, plus the Linux runtime version output. [.github/workflows/ci.yml:28](../../.github/workflows/ci.yml#L28) [.github/workflows/ci.yml:79](../../.github/workflows/ci.yml#L79) [.github/workflows/ci.yml:88](../../.github/workflows/ci.yml#L88) [releases/check-windows/main.go:30](../../releases/check-windows/main.go#L30)
2. Start the completion job for a successful matching build. [.github/workflows/automatic.yml:3](../../.github/workflows/automatic.yml#L3)
3. Compare runtime inputs with the approved commit. [releases/advance.py:53](../../releases/advance.py#L53)
4. If the revision must advance, push normally and request fresh CI for the exact head. [releases/advance.py:88](../../releases/advance.py#L88)
5. Verify the build identity before site signing. [ops/signing/prepare.py:74](../../ops/signing/prepare.py#L74)
6. Authenticate the site receipt and check the release binding. [releases/automatic.py:39](../../releases/automatic.py#L39)
7. Verify the signed receipt and both runtime hashes before creating a CMS-era release. Include its public proof and verify the GitHub upload before recording completion. [releases/publish.py:53](../../releases/publish.py#L53) [releases/publish.py:118](../../releases/publish.py#L118) [releases/publish.py:129](../../releases/publish.py#L129)
8. Push the checked ledger and source tag together without forcing. [releases/automatic.py:197](../../releases/automatic.py#L197)
9. For an explicit ledger repair, review the separate publication workflow. [.github/workflows/publish-runtime.yml:5](../../.github/workflows/publish-runtime.yml#L5)
10. Repair a missing public CMS receipt by appending only its verified proof asset. Keep existing runtimes, sums, tags and receipts immutable. The three pre-receipt releases remain grandfathered. [releases/publish.py:194](../../releases/publish.py#L194)

## If you change this

- **Hits** Catalog metadata, release tag identity and asset selection.
- **Does not hit** The existing enrollment and rollback rules are unchanged.

## Surfaces

The master CI build, site signer, GitHub release and catalog verifier. Inspect the workflow without publishing.

## See

[Approved runtime catalog](../objects/updates/catalog.md)

Start at [.github/workflows/automatic.yml:3](../../.github/workflows/automatic.yml#L3).
