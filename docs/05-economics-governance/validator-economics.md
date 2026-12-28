---
title: BLEEP Validator Economics Overview
document_id: BLEEP_ECON-002
version: 0.1.0
status: Draft
category: Economics Specification
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Validator Economics Overview

## Source map

Validator economics and slashing-related code is located in `crates/bleep-economics/` and `crates/bleep-consensus/`, including validator incentives, distribution, slashing, and validator identity modules.

## Review requirements

A future specification should define:

- stake and bond accounting;
- reward and fee distribution;
- slashing evidence, thresholds, and appeal behavior;
- validator admission, exit, and recovery;
- interactions with consensus finality and governance;
- failure and edge-case tests.

## Status

This overview is Draft. It does not claim that validator economics are live on a public network or that slashing parameters have been independently validated. See [consensus](../02-protocol/consensus.md) and [known limitations](../06-security/known-limitations.md).
