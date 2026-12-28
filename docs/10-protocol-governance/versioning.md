---
title: BLEEP Versioning and Compatibility
document_id: BLEEP-VERSION-001
version: 0.1.0
status: Draft
category: Versioning Process
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Versioning and Compatibility

## Status

This is a Draft guidance document. It does not change protocol or package version identifiers.

## Separate version namespaces

- **Package versions** identify Cargo packages and releases and should follow the repository's semantic versioning policy.
- **Protocol versions** identify protocol behavior and wire compatibility. The current source constant is `CURRENT_PROTOCOL_VERSION = 6` in `crates/bleep-core/src/block.rs`.
- **Document versions** identify specifications, proposals, and decision records independently of both.

Do not silently change a protocol version or treat a documentation version as a protocol upgrade.

## Compatibility review

A change affecting wire formats, state, keys, APIs, or validator behavior must include a compatibility and migration assessment. Coordinated upgrades must identify the required validator rollout and any incompatible earlier versions.

## Deprecation

Deprecated documents and interfaces should remain traceable, identify their replacement, and retain useful historical material. Removal requires a separate reviewed engineering change.

## References

- [Release process](release-process.md)
- [Improvement proposals](improvement-proposals.md)
- [`CHANGELOG.md`](../../CHANGELOG.md)
