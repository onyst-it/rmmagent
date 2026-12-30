# Tactical RMM endpoint agent development

## Inputs

- Working input is the requested change and the affected records in `map/effects/CONTEXT.md`.
- Reference inputs are `map/AGENTS.md`, `.github/workflows/ci.yml` and the cited files for that change.

## Process

1. Check the branch, current diff and intended base. Follow the matching impact row to source and the nearest tests.
2. Change only the affected files. Trace API changes in both directions and keep older clients compatible. Use synthetic test data.
3. Use the fixture selections and target builds in [agent CI](.github/workflows/ci.yml). Start with `go test . -run ^TestReleaseVersionMetadata$` and report any platform skips. Use synthetic inputs and mock transports. Keep signing, service installation, publication and live endpoint testing separate.
4. If an owner, interface or cited file changes, recheck the affected cards using the [map contract](map/CONTEXT.md).

## Outputs

A focused diff with tests, affected integrations, relevant map updates and a record of skipped or failed checks.

## Check

A reviewer compares the changed behavior with the named tests, checks the adjacent consumer and records what remains unverified. A code review does not authorize publishing or deployment.
