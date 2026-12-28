---
title: BLEEP Key Management Overview
document_id: BLEEP_CRYPTO-003
version: 0.1.0
status: Draft
category: Operational Security
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Key Management Overview

## Scope

This Draft guide maps key-management concerns. It does not replace the wallet, validator, executor, or security runbooks.

## Key classes

| Key class | Representative implementation | Operational concern |
|---|---|---|
| Validator signing keys | `crates/bleep-consensus/src/validator_identity.rs`, `crates/bleep-wallet-core/` | Persistent identity, backup, rotation, and recovery |
| Wallet keys and mnemonics | `crates/bleep-wallet-core/src/`, `crates/bleep-cli/` | Encryption, custody, version compatibility, and recovery phrase handling |
| Authentication secrets | `crates/bleep-auth/src/` | Secret generation, storage, rotation, and revocation |
| Executor keys | `crates/bleep-interop/bleep-connect-executor/`, `src/bin/executor.rs` | Signing-key custody and destination-chain transaction authorization |
| P2P/session keys | `crates/bleep-p2p/src/`, `crates/bleep-crypto/src/` | Session establishment and compromise assumptions |

## Operational requirements

- Generate secrets with a suitable random source; never commit them.
- Store secrets in an appropriate secret manager or protected key store.
- Restrict file permissions and back up recovery material securely.
- Document rotation, revocation, loss, and recovery procedures for each key class.
- Do not place real private keys, seed phrases, credentials, or secret-bearing RPC URLs in documentation.

## Existing runbooks

- [Validator guide](../VALIDATOR_GUIDE.md)
- [Deployment guide](../DEPLOYMENT.md)
- [BLEEP Connect security boundaries](../04-interoperability/bleep-connect.md)
- [Wallet crate README](../../crates/bleep-wallet-core/README.md)

## Verification status

This overview did not test key generation, rotation, recovery, or custody controls. Those procedures require operational validation before publication as tested instructions.
