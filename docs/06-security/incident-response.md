---
title: BLEEP Incident Response Overview
document_id: BLEEP_SEC-004
version: 0.1.0
status: Draft
category: Incident Response
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Incident Response Overview

## Vulnerability reports

Follow the canonical [security policy](../../SECURITY.md) for private vulnerability reporting. Do not open public issues for security vulnerabilities or disclose details before a fix is confirmed and coordinated.

## Operational incident checklist

A node or network incident response should:

1. identify the affected commit, network, validator set, and time window;
2. preserve logs, metrics, chain state, and relevant configuration without exposing secrets;
3. determine whether the incident is local, network-wide, cryptographic, consensus-related, or interoperability-related;
4. apply the documented safety or pause procedure only through an authorized path;
5. assess key rotation, validator admission, RPC exposure, and recovery requirements;
6. record impact, evidence, remediation, and follow-up actions;
7. coordinate public disclosure through the security policy.

## Status

This is a Draft operational checklist. It does not replace an approved incident runbook or claim that an incident response plan has been tested. See [deployment](../DEPLOYMENT.md) and [validator guide](../VALIDATOR_GUIDE.md) for existing operational material.
