---
title: BLEEP Monitoring and Troubleshooting Guide
document_id: BLEEP_OPS-004
version: 0.1.0
status: Draft
category: Operations
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Monitoring and Troubleshooting Guide

## Health and metrics

Existing operator documentation identifies:

- `GET /rpc/health` for node and chain status;
- `/metrics` and `/rpc/metrics` for Prometheus-compatible telemetry;
- disk usage and free-space metrics;
- peer, mempool, block-production, and validator status.

See [validator guide](../VALIDATOR_GUIDE.md) and [deployment guide](../DEPLOYMENT.md) for the exact commands and deployment context.

## Operational checks

1. Confirm the node is running the intended commit and network mode.
2. Check RPC health and metrics without exposing credentials.
3. Verify validator registry and protocol-version consistency.
4. Monitor disk usage, NTP synchronization, peer health, and finalized-tip agreement.
5. Preserve logs and evidence during an incident; see [incident response](../06-security/incident-response.md).

## Troubleshooting entry points

- [Build troubleshooting](../08-developers/troubleshooting.md)
- [Existing CI/CD quick reference](../CI_CD_QUICK_REFERENCE.md)
- [Chaos testing](../CHAOS_TESTING.md)

## Status

This is a Draft monitoring index. Metric names and operational behavior must be verified against the current source before being documented as a tested API.
