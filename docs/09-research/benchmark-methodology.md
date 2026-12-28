---
title: BLEEP Benchmark Methodology
document_id: BLEEP_RESEARCH-003
version: 0.1.0
status: Draft
category: Benchmark Methodology
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Benchmark Methodology

## Evidence source

The detailed existing measurements and harness notes are in [benchmark.md](../../benchmark.md). They include local and single-host experiments and explicitly describe their limitations.

## Required benchmark record

Every published benchmark should include:

1. exact source commit and build profile;
2. hardware, operating system, and runtime versions;
3. validator count and network topology;
4. transaction type and workload distribution;
5. test duration, warm-up, and offered load;
6. achieved throughput and rejection/transport-error rates;
7. latency percentiles, including p50, p95, and p99 where available;
8. finality definition and measurement method;
9. failure, retry, and dropped-transaction handling;
10. raw output and reproduction instructions;
11. limitations and independent replication status.

## Measurement boundaries

Do not equate theoretical capacity, offered load, observed inclusion, and finalized throughput. Inclusion through one observer does not prove inclusion on every validator or finality on the network. Simulated projections are not measured performance.

## Current evidence status

The existing benchmark document records local results and states that they do not meet a public-testnet performance bar. This Draft methodology does not create or validate a new benchmark result. See [capability status](../CAPABILITY_STATUS.md) and [known limitations](../06-security/known-limitations.md).
