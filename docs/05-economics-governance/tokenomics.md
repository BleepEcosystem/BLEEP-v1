---
title: BLEEP Tokenomics Overview
document_id: BLEEP_ECON-001
version: 0.1.0
status: Draft
category: Economics Specification
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Tokenomics Overview

## Scope

This Draft overview maps economics-related source code. It does not establish economic security, market value, adoption, or a launch schedule.

## Source map

Economics-related implementation is located in `crates/bleep-economics/`, including distribution, fee-market, oracle, validator-incentive, and tokenomic modules. Constitutional supply and allocation checks are also referenced in source comments and tests.

The crate README and `WHITEPAPER.md` contain additional narrative and parameter claims. Those claims must be checked against the current source before being published as a specification.

## Required specification content

A future tokenomics specification should identify:

- exact supply, allocation, emission, burn, and fee parameters;
- source constants and compile-time or runtime invariant checks;
- governance-changeable versus immutable parameters;
- validator incentive and slashing interactions;
- oracle assumptions and failure behavior;
- compatibility and migration implications;
- tests and measurable acceptance criteria.

## Claims boundary

No token price, market capitalization, revenue, adoption, or investment return is asserted. See [validator economics](validator-economics.md) and [governance](governance.md).
