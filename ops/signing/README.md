# Master release channel

A master push authorizes deployment. Increment all four-part version resources together for a changed runtime. Never reuse a signed version. Documentation, CI changes and previously recorded versions do not cause a reinstall.

1. The push workflow tests the version, recovery and signing boundaries, compiles the supported platforms, and uploads only two unsigned x64 inputs plus the commit and version. The artifact expires after seven days.
2. A separately installed, root-owned signing service polls the latest master push. It requires an exact repository, successful workflow, matching head, unexpired artifact and SHA-256, as well as Linux ELF and Windows PE validation. The site supplies its own pinned, isolated signer. It runs no code from the inputs. Only new versions enter the versioned download directory. A hold file pauses new signatures.
3. The completion workflow waits for the attached CMS proof over HTTPS. It checks the exact signer certificate, source SHA, workflow ID, input digest, version and both runtime hashes. The existing publisher checks real download bytes and creates a stable release. The job verifies GitHub asset digests, commits the ledger and its map pointer, and pushes both with the source tag without forcing. The built-in workflow token does not recursively trigger the build.
4. The independent site verifier checks GitHub metadata against the locally signed manifest and runtime bytes. Agent Updates applies existing group priorities, bridge requirements, recovery checks and automatic-update preferences. Only Windows amd64 and Linux amd64 are promoted.

## Operations

Keep privileged helpers pinned outside the API. The site must provide sign-container and sign-functions, a read-only Actions credential, the existing code signing identity and an exact public HTTPS route for the proof and runtimes. Keep enrollment data, customer identifiers and credentials out of artifacts. Install the timer only after reviewing the host-specific configuration. Use prepare.py --check-input to validate a completed current build without signing. Verify GitHub Actions and the host journal after changing automation.

If CI fails, the head moves, a tag points elsewhere, credentials expire, the signer times out or the update service rolls back, investigate the evidence before retrying. A release committed during publication can prevent the ledger push. Reconcile the signed source, release digests and map before the next version. Never force master, overwrite a receipt or replace released bytes. The existing catalog workflow remains available for explicit publication or repair.
