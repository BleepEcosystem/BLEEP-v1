# BLEEP Connect — Security Model & Trust Assumptions

This document states, for every component of the protocol, **what is
proven, what is assumed, and what is explicitly not claimed**
(Specification §5, §10, §16 Phase 0, §19.10). It is part of the
deliverable: capabilities whose assumptions are not written down here
must not be relied upon.

> **Status:** engineering implementation, not yet independently
> audited. No production deployment should occur before an independent
> security review (Specification §16 Phase 7, §18). Nothing in this
> document is a certification.

## 1. What proves what

| Claim | Mechanism | Trust assumption |
|---|---|---|
| A message was sent by its claimed sender | Domain-separated canonical encoding (`BLEEP-CONNECT-MESSAGE-V1:`) + signature checked by the node (SPHINCS+ keys registered per signer, or secp256k1 recovery for EVM signers) | Signer's private key uncompromised; public key correctly registered out-of-band |
| A source-chain transaction exists and is final | Verification engine (§5): per-chain verifiers. EVM: header-chain continuity + MPT inclusion against the header's `transactions_root`/`receipts_root` + per-network finality depth. BLEEP: recomputed `canonical_hash`, pinned committee hash for the epoch, >2/3 *floor-quorum* SPHINCS+ finality certificate, Merkle inclusion against the certified header | EVM: honest majority + finality depths (Ethereum/Sepolia 12 confs; Polygon 128; L2s 1 = sequencer confirmation — a weaker, documented assumption). **Header-chain continuity alone is never sufficient**; finality depth is separately required. BLEEP: correct committee snapshot pinned for the epoch |
| A destination transfer happened | Signed on-chain transaction broadcast by `EvmDestinationExecutor`; reported hash is the RPC-accepted hash **verified equal to `keccak256(signedBytes)`**; receipt + `IntentFulfilled` event cross-checked by the verification framework | Destination RPC is live; executor's EVM key uncompromised; BleepFulfill contract deployed at the configured address |
| Delivery was acknowledged | Destination-side signed ack bound to the message ID, signer must be the message recipient or the destination app | Recipient/app key uncompromised |
| A transfer settled exactly once | Layer-4 gates in order: signature (where key registered / strict mode), amount + timeout, atomic single-winner state claim, atomic settlement nullifier (`BLEEP-CONNECT-SETTLE-V1:`). Plus ledger duplicate-settlement guard | Single node process (or RocksDB-backed) owns the nullifier set; cross-process deployments must ensure the same nullifier backend is shared |
| Escrow backs minted supply | Asset ledger solvency invariant `escrow_held == outstanding_supply`, checked by reconciliation; divergences raise security events | Escrow verifier on the node is correct (see §3) |
| Layer-3 "ZK proofs" | **PQ attestations, not validity proofs.** SPHINCS+ signatures over domain-separated transcripts binding 8 public inputs. They prove *the attestation key signed these inputs* — nothing more | Attestation key holder is trusted to bind truthful inputs. Source truth comes only from the verification engine above |

## 2. Chains without a verifier fail closed

EVM chains use their implemented header/MPT/finality verifier, Bitcoin uses
its SPV verifier, and BLEEP requires an explicitly pinned committee. Solana,
Cosmos, Near, Polkadot, StarkNet, Filecoin, Celestia, Sui, Aptos, and
`Custom(_)` remain explicitly fail-closed in this build. There is no path
that treats a relayer's assertion, a locally generated ID, or an RPC response
as source truth without the applicable inclusion and finality evidence.
Legacy Ed25519 authentication is rejected rather than silently treated as a
supported chain verifier.

## 2a. Canonical intent identity and remote execution

`InstantIntent::calculate_id` hashes the versioned
`BLEEP-CONNECT-INTENT-V2:` encoding of every stored intent field except the
derived `intent_id` cache. Length-prefixed variable fields and explicit chain
tags prevent concatenation and named/custom-chain ambiguities. Submission,
durable restore, bidding, execution, and settlement validate the cached ID
against that calculation.

`/rpc/connect/intents/pending` returns both the calculated ID and the complete
`intent` object. Remote executors reject flat-only legacy responses and any
cached/response ID mismatch; they do not fill omitted assets, signatures, or
escrow evidence with defaults. The explicit `ExecutionProof` signature
preimage remains `sha256(intent_id || dest_tx_hash ||
delivered_amount_be)` and is a separate wire format from the intent ID.

## 3. Escrow verification (Layer 4)

`Layer4Instant` requires an `EscrowVerifier` (fail-closed default:
no verifier ⇒ no submissions). The verifier is supplied by the node
operator and must check the escrow against source-chain evidence.
The test/verifier fixtures in this repo are **not** production
verifiers.

## 4. Executor & relayer economics — no unfair slashing

Relayers/executors are never slashed for being slow or offline.
Bond slashing exists only for objectively provable faults
(invalid proof submitted, double-execution claim, forged receipt),
each requiring an evidence hash, a dispute/appeal window
(`DEFAULT_DISPUTE_WINDOW_SECS`), and an explicit uphold step.
Availability problems are handled by claim leases and reputation
scores only.

## 5. Governance & emergency powers

- All parameter changes (fees, finality depths, verifier
  replacements, bonds, pause/resume) go through timelocked proposals
  (default 48h) with weighted approval and a durable, append-only
  audit log. There is no single-admin-key path that changes the
  security model silently.
- The single fast path is **pausing** (fail-closed direction),
  executable immediately by emergency-council members — still via a
  proposal record, still audited, never applicable to *resuming* or
  to acquiring power.
- Verifier upgrades must record a fingerprint of the incoming
  verifier's documented trust assumptions before the timelock.

## 6. BleepFulfill contract (Sepolia)

A payment rail, not a verifier (see contract NatSpec):
multi-executor registry (individually revocable), per-intent replay
nullifier, deadline + minimum enforcement, atomic
`msg.value` forwarding (the contract custodies no executor funds),
per-executor fulfilment counters, and `IntentFulfilled` events that
the off-chain verification framework cross-checks. Executor keys are
trusted to pay their own fulfilments; a compromised executor key can
only spend that executor's ETH.

## 7. Key management

- Executor EVM private keys are loaded from environment
  (`BLEEP_EXECUTOR_PRIVATE_KEY`) by the executor binary; production
  deployments should use an HSM/KMS-backed `SecureSigner` instead.
- SPHINCS+ keys: `BLEEP_EXECUTOR_KEY` bundle for the executor binary;
  node validator keys via the orchestrator constructor (operator
  responsibility: HSM/encrypted storage).
- No key material is ever logged. Public keys may be logged.

## 8. Monitoring

`SecurityMonitor` records invalid-proof attempts, verification
failures, replay attempts, reconciliation divergences, emergency
pauses, double-execution attempts, rate-limit events and governance
actions; all are surfaced by BleepScan (`/rpc/blescan/security-events`)
and persisted across restarts.

## 9. Known limitations (honest list)

1. Focused local tests were run with the available offline Rust toolchain;
   they are not a claim that the full workspace passed. The RPC library suite
   passed 48/48 with `RUST_MIN_STACK=16777216`; its default-stack run aborts
   in `dapp_token_cannot_mint_rotate_or_register_operators` with a stack
   overflow. The same abort was reproduced with `arbitrary_precision`
   disabled, so this is a separate test-runtime limitation, not evidence of a
   JSON-precision regression. CI remains the compiler/test record for a clean
   checkout, and no workspace-wide or production-readiness certification is
   made here.
2. BleepFulfill v2 requires compilation and Sepolia testnet
   verification with Foundry before deployment.
3. Source verification is implemented only for the EVM matrix, Bitcoin SPV,
   and explicitly pinned BLEEP committees. Solana/Cosmos/Near/Polkadot/
   StarkNet/Filecoin/Celestia/Sui/Aptos and custom chains remain fail-closed;
   no live foreign-chain conformance run is claimed.
4. Layer-3 batch `aggregated_proof` field is unused; batches anchor
   via the commitment chain.
5. Cross-process deployments must share the nullifier/settlement
   backend; the in-memory defaults are single-process.
6. Independent security audit outstanding (required before production).
7. BLEEP transaction inclusion and signature-availability commitments are
   distinct formats. The signature-commitment verifier binds the ordered
   domain-separated leaves and `tx_count`, and rejects canonical empty padding
   leaves so duplicate-last/count aliases cannot bypass that binding. The
   transaction Merkle format is not reused as a signature commitment.
8. Layer-4 durable snapshots use the new version-1 canonical container in this
   change set. Unsupported versions and snapshots whose intent IDs, cached IDs,
   status references, or pending proofs are inconsistent are refused; opaque
   old snapshots are not migrated or guessed. The committed base had no
   Layer-4 snapshot format to migrate.
