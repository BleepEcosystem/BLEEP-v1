---
title: BLEEP Documentation Audit and Disposition Register
document_id: BLEEP-DOC-AUDIT-001
version: 1.0.0
status: Draft
category: Documentation Audit
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-27
implementation_status: In Progress
---

# BLEEP Documentation Audit and Disposition Register

> **Post-audit reconciliation (2026-12-27).** This register is a dated record of the
> 2026-12-19 working tree and is not rewritten when later changes move files. Two
> entries have since been resolved: `docs/ARCHITECTURE.md` was renamed to
> `docs/bleep-connect-architecture.md` and `docs/architecture.md` to
> `docs/codebase-architecture.md` (the duplicate-name finding is closed, both
> documents are now tracked, and every inbound link is repaired — verified by
> `tools/docs/check_docs.py`). `docs/SECURITY.md` is tracked as well. Rows below
> that name the old paths describe the audit snapshot; read them as history.

## Audit basis

- **Source commit:** `429ebd483ce796d2033f1c8a19ca214df4b38b3a`.
- **Audit execution date:** 2026-12-19 (the repository session date).
- **BPDS source date:** 2026-12-26 (the date on the supplied proposal; this is not a claim that the repository audit occurred on that date).
- **Scope:** the 58 Markdown files present before this BPDS change, excluding vendored dependencies and build output.
- **Working-tree caveat:** the checkout already contained uncommitted source, documentation, workflow, and untracked-file changes. Those changes were preserved. This register describes the working tree, not a clean build of the named commit; statuses must be revalidated after the existing changes are reconciled.
- **BPDS commit scope:** this change includes the new BPDS documents, the documentation checker/workflow, and selected documentation link repairs. Pre-existing untracked files, including `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, and `sdks/typescript/README.md`, remain outside this commit and require separate retention and reconciliation.
- **Method:** inventory, relative-link check, and comparison with repository source paths and existing technical narratives. This was not a security audit, a test run, or verification of every technical claim.

## Findings requiring follow-up

1. `docs/architecture.md` and `docs/ARCHITECTURE.md` are different documents with overlapping names and different scopes. They must not be silently merged; their owners should choose a canonical home and preserve history.
2. The initial relative-link scan found broken links, including references to absent `docs/specs/` documents and stale architecture links. The checker's reported links are repaired or redirected to existing documents in this change; missing historical specifications are not fabricated.
3. `RESEARCH.md` contains Protocol Version 5 framing and claims that require reconciliation with the current source and the capability register before investor use.
4. The root README, whitepaper, roadmap, crate READMEs, and threat model contain technical and maturity claims that need claim-by-claim review. This change does not certify those claims.
5. The attached standard supplies responsibility areas, but does not verify GitHub handles, authorship, reviewers, or approval. No `CODEOWNERS` rules are enabled by this change.
6. No independent security audit, public-testnet genesis, sustained multi-host testnet run, or production deployment is evidenced by this documentation audit.

## Disposition register

“Retain” means keep the document and review it through the normal BPDS lifecycle. “Revise” means retain the substantive material but correct, reconcile, or add evidence. No historical document is deleted by this change.

| Existing document | Disposition | Reason / next action |
|---|---|---|
| `.github/ISSUE_TEMPLATE/bug_report.md` | Retain | Keep the issue template; link security reports to the private policy. |
| `.github/ISSUE_TEMPLATE/feature_request.md` | Retain | Keep the feature template; route protocol changes through BIP review where applicable. |
| `.github/SECURITY.md` | Retain | Keep as a pointer to the canonical disclosure policy. |
| `BUILDING.md` | Revise | Test examples and reconcile toolchain/configuration details with `docs/08-developers/build-from-source.md`. |
| `CHANGELOG.md` | Retain | Preserve as the historical release record. |
| `CODE-OF-CONDUCT.md` | Retain | Keep the community policy. |
| `CONTRIBUTING.md` | Revise | Add BPDS, BIP, evidence, and documentation-review requirements. |
| `DEAD_CODE_DISPOSITIONS.md` | Retain | Preserve as an engineering disposition record, not a protocol specification. |
| `DEPENDENCY_DISPOSITIONS.md` | Retain | Preserve as an engineering disposition record. |
| `DEVLOG.md` | Retain | Preserve as a historical log; do not treat it as current specification. |
| `ORPHAN_DISPOSITIONS.md` | Retain | Preserve as an engineering disposition record. |
| `README.md` | Revise | Add documentation navigation and a current-status link; reconcile unsupported claims in the later investor-documentation phase. |
| `RESEARCH.md` | Revise | Reconcile Protocol Version 5 framing and unsupported deployment/performance claims with current evidence. |
| `ROADMAP.md` | Revise | Reconcile milestones with `docs/CAPABILITY_STATUS.md` and retain explicit release gates. |
| `SECURITY.md` | Revise | Keep the disclosure policy; reconcile security claims and audit status with `docs/06-security/audit-status.md`. |
| `TEST_RESTORATION.md` | Retain | Preserve as a test-engineering record. |
| `WHITEPAPER.md` | Revise | Preserve historical technical material while reconciling claims, metadata, and current limitations. |
| `benchmark.md` | Retain | Preserve as benchmark evidence with its methodology and limitations; link the benchmark methodology guide. |
| `crates/bleep-ai/README.md` | Retain / link | Keep crate-level documentation and link to the central architecture and capability records. |
| `crates/bleep-auth/README.md` | Retain / link | Keep crate-level documentation; review key-management claims against source. |
| `crates/bleep-cli/README.md` | Retain / link | Keep crate-level documentation; test examples before publication. |
| `crates/bleep-consensus/README.md` | Retain / link | Keep crate-level documentation; link consensus evidence and limitations. |
| `crates/bleep-core/README.md` | Retain / link | Keep crate-level documentation and source mapping. |
| `crates/bleep-crypto/README.md` | Retain / link | Keep crate-level documentation; preserve algorithm and lifecycle limitations. |
| `crates/bleep-economics/README.md` | Retain / link | Keep crate-level documentation; link tokenomics and validator economics. |
| `crates/bleep-governance/README.md` | Retain / link | Keep crate-level documentation; distinguish on-chain governance from BIP review. |
| `crates/bleep-indexer/README.md` | Retain / link | Keep crate-level documentation and API references. |
| `crates/bleep-interop/README.md` | Revise | Reconcile live-deployment and security claims with `docs/04-interoperability/` and the capability register. |
| `crates/bleep-p2p/README.md` | Retain / link | Keep crate-level documentation; link networking assumptions and tests. |
| `crates/bleep-pat/README.md` | Retain / link | Keep crate-level documentation and link execution documentation. |
| `crates/bleep-rpc/README.md` | Revise | Repair the specification link and reconcile endpoint examples with the API reference. |
| `crates/bleep-scheduler/README.md` | Retain / link | Keep crate-level documentation. |
| `crates/bleep-state/README.md` | Retain / link | Keep crate-level documentation; link state and recovery specifications. |
| `crates/bleep-telemetry/README.md` | Retain / link | Keep crate-level documentation; link monitoring guidance. |
| `crates/bleep-vm/README.md` | Retain / link | Keep crate-level documentation; link execution-engine boundaries and limitations. |
| `crates/bleep-wallet-core/README.md` | Retain / link | Keep crate-level documentation; reconcile key versions and custody guidance. |
| `crates/bleep-zkp/README.md` | Retain / link | Keep crate-level documentation; preserve the bounded-proof non-goals. |
| `deploy/aws/README.md` | Retain | Keep as an AWS operations runbook; link the operations index. |
| `docs/ARCHITECTURE.md` | Merge candidate / retain | Preserve the BLEEP Connect architecture map until the duplicate architecture documents are reviewed. |
| `docs/CHAOS_TESTING.md` | Retain / link | Keep as resilience-test documentation; record scope and evidence. |
| `docs/CI_CD_PIPELINE.md` | Revise | Repair the stale architecture link and add the documentation workflow. |
| `docs/CI_CD_QUICK_REFERENCE.md` | Retain / revise | Preserve the operational quick reference and verify its commands. |
| `docs/DEPLOYMENT.md` | Retain / link | Keep as the detailed operator runbook; link the operations index. |
| `docs/DEVNET.md` | Retain / revise | Retain local development material and clearly label its network scope. |
| `docs/GENESIS_CEREMONY.md` | Retain | Preserve the procedure; do not imply that a public ceremony occurred. |
| `docs/SECURITY.md` | Retain / link | Keep the BLEEP Connect security model and link the central security index. |
| `docs/SECURITY_POLICY.md` | Retain | Preserve as a pointer to the canonical vulnerability-disclosure policy. |
| `docs/THREAT_MODEL.md` | Revise | Reconcile Sprint labels, current source, and open risks with the security documentation. |
| `docs/VALIDATOR_GUIDE.md` | Retain / link | Keep as the detailed validator runbook; link the operations index. |
| `docs/VALIDATOR_PREREGISTRATION.md` | Retain | Preserve the proposed admission procedure without implying an active public intake. |
| `docs/architecture.md` | Revise / merge candidate | Repair clear links and resolve the duplicate architecture document through owner review. |
| `docs/glossary.md` | Retain / link | Keep terminology definitions and align them with BPDS terminology. |
| `docs/shard_recovery.md` | Retain / link | Keep as detailed recovery material; link state-management documentation. |
| `docs/tutorials/build_node.md` | Revise | Repair specification links and test the documented commands against a supported release. |
| `docs/tutorials/tutorials.md` | Revise | Repair stale examples and link the developer tutorial index. |
| `docs/tutorials/write_contract.md` | Revise | Repair stale links and verify contract examples before publication. |
| `sdks/typescript/README.md` | Retain / revise | Keep SDK documentation; verify installation and examples against the SDK source. |
| `tools/chaos/README.md` | Retain / link | Keep the chaos-test runbook and link resilience evidence. |

## Link repair register

The following missing targets are intentionally **not** fabricated by this change:

- `docs/specs/rpc_api_spec.md`
- `docs/specs/state_transition.md`
- `PHASE5_COMPLETE_ARCHITECTURE.md`
- `bleep-vm.md`, `governance.md`, `tokenomics.md`, `security.md`, and `pat.md` at the paths referenced by old documents

Clear links are redirected to existing crate READMEs, the root security policy, or new BPDS overview documents. A future technical owner may publish the missing specifications with source mapping and test evidence.

## Validation record

- **Command:** `python3 tools/docs/check_docs.py`.
- **Executed:** 2026-12-19.
- **Working-tree result:** PASS — 110 Markdown files, 52 BPDS-managed documents, and 322 relative links checked.
- **Staged-snapshot result:** PASS — 103 Markdown files, 52 BPDS-managed documents, and 320 relative links checked. This validates the exact files selected for the commit, excluding pre-existing untracked files.
- **Additional local checks:** Python syntax compilation passed; the staged `git diff --check` passed.
- **CI:** `.github/workflows/docs.yml` invokes the same checker. The GitHub Actions workflow has not been executed in this local pass.
- **Not verified by this command:** external-link availability, Markdown/style linting, spelling, executable examples, Rust or Solidity tests, and independent technical or security review.

## Phase exit assessment

- **Phase 1 — audit:** inventory and initial dispositions are recorded; technical claim reconciliation remains.
- **Phase 2 — standards:** BPDS metadata, templates, ownership guidance, and the BIP process are added as Draft material pending maintainer approval.
- **Phases 3–7:** not declared complete. Protocol, developer, security, investor, and release validation require the evidence and review gates in the attached standard.
- **Documentation-only checkpoint:** the relative-link and managed-metadata checks pass; this is not an investor-ready release declaration.
