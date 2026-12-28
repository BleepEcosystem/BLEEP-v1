---
title: BLEEP Documentation
document_id: BLEEP-DOCS-001
version: 1.0.0
status: Draft
category: Documentation Index
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Documentation

This index is part of the BLEEP Protocol Documentation Standard (BPDS) implementation. It is a navigation aid, not a claim that every subsystem is implemented, tested, audited, or production-ready.

## Start here

- [Investor overview](../INVESTOR_OVERVIEW.md) — concise, evidence-oriented project summary.
- [Capability status](CAPABILITY_STATUS.md) — source-mapped capabilities, verification evidence, and limitations.
- [Documentation audit](DOCUMENTATION_AUDIT.md) — source commit, inventory, dispositions, and open findings.
- [BPDS standard](BPDS.md) — the supplied proposed documentation standard.
- [Contributor ownership](CONTRIBUTOR_OWNERSHIP.md) — proposed responsibility areas and attribution rules.
- [Whitepaper](../WHITEPAPER.md) — historical technical narrative; reconcile claims before investor use.
- [Roadmap](../ROADMAP.md) — project milestones and release gates.

## Documentation map

| Area | Entry point | Status |
|---|---|---|
| Overview | [Introduction](01-overview/introduction.md) | Draft overview |
| Protocol | [Protocol overview](02-protocol/protocol-overview.md) | Draft overview; detailed source review remains |
| Cryptography | [Cryptographic overview](03-cryptography/cryptographic-overview.md) | Draft overview; conformance is not claimed |
| Interoperability | [BLEEP Connect](04-interoperability/bleep-connect.md) | Draft overview; deployment and verifier limitations apply |
| Economics and governance | [Tokenomics](05-economics-governance/tokenomics.md) | Draft overview |
| Security | [Security index](06-security/security-architecture.md) | Draft index; independent audit outstanding |
| Operations | [Node deployment](07-operations/node-deployment.md) | Draft index; use the detailed runbooks |
| Developers | [Getting started](08-developers/getting-started.md) | Draft guide; test examples before publication |
| Research | [Research overview](09-research/research-overview.md) | Draft index; historical claims require review |
| Protocol governance | [Improvement proposals](10-protocol-governance/improvement-proposals.md) | Draft BIP process |

## Existing material and BPDS entry points

The BPDS structure does not replace useful crate-level or operational documentation. Existing runbooks remain authoritative until their owners reconcile them with the capability register:

- [Build from source](../BUILDING.md)
- [Deployment](DEPLOYMENT.md)
- [Validator guide](VALIDATOR_GUIDE.md)
- [Threat model](THREAT_MODEL.md)
- [BLEEP Connect overview](04-interoperability/bleep-connect.md)
- [Security architecture](06-security/security-architecture.md)
- [Benchmark evidence](../benchmark.md)
- [Crate READMEs](../crates/)

## Documentation checks

Run the dependency-free documentation checker from the repository root:

```bash
python3 tools/docs/check_docs.py
```

The checker validates BPDS front matter, document identifiers, and relative Markdown links. External link checking, spelling, code-example execution, and technical claim review remain manual or require separately configured tooling.

## Documentation pull-request rule

A material protocol, API, configuration, security, or operational change must include the corresponding documentation update, or a documented explanation of why no documentation change is required. The pull request should identify affected components, specifications or BIPs, tests and evidence, compatibility and migration impact, security implications, and required reviewers.
