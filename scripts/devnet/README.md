# scripts/devnet

Local multi-validator network orchestration.

| File | Purpose |
|---|---|
| `localnet.sh` | `up`, `down`, `status`, `verify`, `logs`, `reset`, `env` for an N-validator loopback network |
| `verify_localnet.py` | The evidence step: liveness, peer mesh, block production and cross-node block-hash agreement |

Runbook: `docs/07-operations/localnet.md`.

```bash
cargo build --release --bin bleep --bin bleep-validator-keygen
scripts/devnet/localnet.sh up --validators 4
scripts/devnet/localnet.sh verify
scripts/devnet/localnet.sh down
```

Design rules this tooling follows:

- It never enables `BLEEP_SINGLE_NODE_DEV_MODE`; multi-validator networks run in
  network mode `dev` with an explicit pinned validator registry.
- It never invents defaults that weaken a node: the registry hash, the JWT
  secret and the state directory are always explicit.
- It fails loudly: an unusable binary, an occupied port, a missing registry hash
  or a node without peers is an error, not a warning.
