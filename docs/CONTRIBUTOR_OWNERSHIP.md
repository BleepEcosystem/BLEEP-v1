---
title: BLEEP Contributor Ownership and Attribution
document_id: BLEEP-DOC-OWNERS-001
version: 1.0.0
status: Draft
category: Documentation Governance
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# Contributor Ownership and Attribution

## Status of this register

The responsibility areas below are supplied by the proposed BPDS document. They are a starting point for discussion, not proof of authorship, review responsibility, GitHub identity, or approval. Exact GitHub usernames and repository paths must be verified before enabling `CODEOWNERS` rules.

No `CODEOWNERS` file is enabled by this change. Display names must not be used as GitHub handles.

## Proposed responsibility areas

| Contributor | Responsibility area supplied by the proposal | Documentation ownership to confirm |
|---|---|---|
| Hameeda Muhammad | Quantum-related cryptography | Post-quantum and quantum-related cryptography documentation, design notes, assumptions, and implementation references |
| Halima Abdulazeez | Smart contracts | Contract specifications, architecture, deployment and verification guides, and contract testing documentation |
| Muhammad Attahir | General development, substructure, and architecture | Core protocol architecture, system structure, integration, and related engineering documentation |
| Darul Fikr | Other development areas | Supporting development areas not assigned above, with ownership recorded per component |

These assignments do not imply that a person authored every file in an area. Code authorship must be derived from verifiable Git history and pull requests.

## Attribution rules

1. Distinguish technical ownership, review responsibility, and actual authorship.
2. Attribute code contributions using verifiable Git history and pull requests.
3. Record co-authors and reviewers where applicable.
4. Keep responsibility assignments current as the team changes.
5. Verify exact GitHub usernames before adding handles to repository files.
6. Do not infer maintainer approval from a name in this register.

## Review workflow

A documentation owner may be asked to review technical accuracy in their area. A reviewer may request source references, test evidence, or a limitation statement. Approval requires an explicit repository decision by authorized maintainers; this document does not define or imply on-chain governance approval.

## CODEOWNERS preparation

Before adding `CODEOWNERS` entries:

1. Confirm the real repository path for each area.
2. Verify the GitHub handle through an authoritative account or maintainer confirmation.
3. Record the reviewer and the date of verification.
4. Test that the selected paths match intended files.
5. Obtain maintainer approval for required reviews.

Until then, use the normal pull-request review process and record required reviewers in the pull request.
