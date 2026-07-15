# Versioning

Codex Capability Advisor uses Semantic Versioning for public releases:
`MAJOR.MINOR.PATCH`.

Before version 1.0, the public CLI and catalog contracts are usable but may
still change between minor releases. Patch releases should remain compatible
within the same minor line.

## What is versioned

The release version covers:

- skill instructions and routing policy;
- Python CLI behavior and command-line flags;
- catalog normalization and publication behavior;
- tests and public documentation.

The generated catalog also carries independent schema fields:

- `schema_version` is the compatibility contract;
- `schema_revision` identifies additive or tightened behavior within that
  contract.

A release version change does not automatically imply a schema-version change,
and a schema-revision change should be documented in the changelog.

## Compatibility expectations

- **Patch**: bug, test, privacy, or documentation fixes without an intended
  public contract break.
- **Minor**: backward-compatible features, new metadata, or a documented
  pre-1.0 contract adjustment.
- **Major**: stable public contract break after 1.0.

Codex CLI output is an upstream dependency and can change independently. A
release should state the Codex versions and platforms actually verified rather
than claiming universal compatibility.

## Release contents

Each release should include:

- an updated `CHANGELOG.md` entry with the release date;
- passing repository validation and tests;
- a reviewed privacy/publication scan;
- matching documentation for user-visible behavior;
- a Git tag formatted as `vMAJOR.MINOR.PATCH`.
