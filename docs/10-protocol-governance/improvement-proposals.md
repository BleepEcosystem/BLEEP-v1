---
title: BLEEP Improvement Proposal Process
document_id: BLEEP-BIP-PROCESS-001
version: 1.0.0
status: Draft
category: Protocol Governance Process
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Improvement Proposals (BIPs)

## Status and scope

This is a **Draft repository documentation process**, not an approved protocol standard and not an on-chain governance mechanism. It governs how substantive protocol, API, configuration, security, operational, and documentation changes are proposed and reviewed in the repository.

The process is inspired by documentation and proposal practices in other ecosystems. It does not imply that BLEEP has equivalent governance, adoption, or maturity.

## Lifecycle

```text
Draft → Review → Accepted / Rejected → Implemented → Final
                  │             │
                  │             └──→ Deferred / Withdrawn
                  └──→ Deferred / Withdrawn
```

| Status | Meaning |
|---|---|
| Draft | Being written; not submitted for approval |
| Review | Submitted for technical and maintainer review |
| Accepted | Approved for implementation by authorized repository maintainers |
| Rejected | Not approved; reasons and alternatives are recorded |
| Implemented | Accepted proposal has a source mapping and implementation evidence |
| Final | Implemented and reviewed as complete; may later be superseded |
| Deferred | Postponed with a recorded reason and revisit condition |
| Withdrawn | Author withdrew the proposal |

An accepted proposal is not automatically implemented. Implementation is not automatically tested, audited, deployed, or production-ready.

## Proposal contents

Use [`docs/templates/proposal-template.md`](../templates/proposal-template.md). Each proposal must include:

- proposal number, title, authors, and status;
- problem and motivation;
- goals and non-goals;
- proposed technical design;
- alternatives considered;
- compatibility and migration implications;
- security assumptions and risks;
- performance implications, with evidence type labeled;
- implementation plan and affected components;
- tests and measurable acceptance criteria;
- reviewers and decision record;
- references and revision history.

## Identifier allocation

1. Check the repository and existing proposal identifiers before selecting a number.
2. Do not reuse an identifier for a different proposal.
3. Do not infer that a number is approved because it appears in a register.
4. Record the decision and any renumbering in the revision history.

The BIP-39 mnemonic standard mentioned in source code is unrelated to BLEEP Improvement Proposals.

## Proposed initial topic register

The following topics are suggestions from the BPDS proposal. They are **not existing approved standards**.

| Proposed ID | Topic | Register status |
|---|---|---|
| BIP-0001 | BLEEP Improvement Proposal Process | Draft proposal |
| BIP-0002 | Consensus Protocol Specification | Proposed topic only |
| BIP-0003 | Post-Quantum Cryptography Architecture | Proposed topic only |
| BIP-0004 | BLEEP Connect Interoperability Standard | Proposed topic only |
| BIP-0005 | Validator Lifecycle and Recovery | Proposed topic only |
| BIP-0006 | Protocol Governance Framework | Proposed topic only |

Only BIP-0001 has a draft proposal in this change. The other topics require authors, source analysis, review, and explicit identifier confirmation before drafting.

## Review and approval

1. Authors submit a Draft proposal through a pull request.
2. Maintainers move it to Review and identify technical reviewers.
3. Reviewers assess design, compatibility, security, performance, tests, and documentation.
4. Authorized repository maintainers record Accept, Reject, Defer, or Withdraw in a decision record.
5. Implementation starts only after the required approval.
6. Implementation evidence is linked before the proposal can become Implemented or Final.

Review responsibility must be assigned to verified GitHub accounts. The names in [contributor ownership](../CONTRIBUTOR_OWNERSHIP.md) are not automatically reviewers or approvers.

## Relationship to on-chain governance

Repository BIP review is an off-chain documentation and engineering process. It must not be described as on-chain governance approval unless the actual governance mechanism has approved the proposal and the evidence is linked.

## Current proposal

- [BIP-0001: BLEEP Improvement Proposal Process](bips/BIP-0001.md) — Draft

## Related documents

- [Specification template](../templates/specification-template.md)
- [Decision record template](../templates/decision-record-template.md)
- [Release process](release-process.md)
- [Versioning](versioning.md)
