---
title: BLEEP Ecosystem Overview
document_id: BLEEP-OVERVIEW-003
version: 0.1.0
status: Draft
category: Overview
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Ecosystem Overview

The repository is organized as a Cargo workspace with crates for core protocol types, cryptography, consensus, state, execution, networking, interoperability, economics, governance, developer tooling, and operations.

## Component groups

| Group | Representative paths | Documentation status |
|---|---|---|
| Core and consensus | `crates/bleep-core/`, `crates/bleep-consensus/` | Source-mapped; technical specification remains Draft |
| Cryptography and proofs | `crates/bleep-crypto/`, `crates/bleep-zkp/`, `crates/bleep-wallet-core/` | Source-mapped; conformance and audit not claimed |
| Execution and assets | `crates/bleep-vm/`, `crates/bleep-pat/` | Source-mapped; interface review remains |
| State and indexing | `crates/bleep-state/`, `crates/bleep-indexer/` | Source-mapped; recovery and durability require validation |
| Networking and authentication | `crates/bleep-p2p/`, `crates/bleep-auth/` | Source-mapped; threat model requires reconciliation |
| Interoperability | `crates/bleep-interop/` | Partially implemented; verifier and deployment limitations apply |
| Economics and governance | `crates/bleep-economics/`, `crates/bleep-governance/` | Source-mapped; governance approval is distinct from BIP review |
| Developer and operator tooling | `crates/bleep-cli/`, `crates/bleep-rpc/`, `scripts/`, `sdks/` | Examples require testing before publication |

Each crate retains its own README alongside the source. The central [capability register](../CAPABILITY_STATUS.md) records material capabilities and limitations.

## Ecosystem maturity

No claim is made that the wallet, explorer, SDK, website, or external integrations are complete. Their status must be assessed individually against source, tests, and deployment evidence.
