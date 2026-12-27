# bleep-connect-layer1-social

**Social consensus layer for catastrophic scenarios**

The last-resort governance path. When something happens that no verifier can
prove — a chain reorg that orphans a settled transfer, a quantum break of a
signature scheme, a critical bug in an adapter, an emergency protocol upgrade —
the protocol needs a deliberate human-authorized decision rather than an
automatic one.

---

## Contents

| Item | Role |
|---|---|
| `Layer1Social` | Facade over the registry, proposal store and arbitration engine. |
| `VoterRegistry`, `RegisteredVoter` | Who may vote, with what weight. |
| `ProposalStore` | Durable proposals and their lifecycle. |
| `ProposalOutcome`, `ProposalResult` | Outcome classification, including ties and quorum failure. |
| `ArbitrationEngine` | Evaluates proposals against the rules in force. |
| `EmergencyController` | Time-boxed emergency actions, with the narrowest possible scope. |

## Design constraints

- **Timelocked by default.** Emergency powers are the only fast path and are
  explicitly bounded; everything else waits out its delay.
- **Every action is audited.** Proposals, votes and executions are recorded so a
  later review can reconstruct who decided what and when.
- **No privileged operator in normal operation.** Unbonded or unregistered
  identities cannot trigger outcomes.

---

## Test coverage

**No unit tests yet.** Quorum failure, tie handling and emergency time-boxing are
the interesting cases and are not covered by unit tests today. Tracked in
[`ROADMAP.md`](../../../ROADMAP.md).

---

## Documentation

- [BLEEP Connect architecture map](../../../docs/bleep-connect-architecture.md)
- [Governance and economics index](../../../docs/05-economics-governance/)

---

## License

Licensed under **MIT OR Apache-2.0**.
