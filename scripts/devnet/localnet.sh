#!/usr/bin/env bash
# BLEEP local multi-validator network.
#
# Starts a real N-validator network on loopback: per-validator SPHINCS+/Kyber key
# material, a pinned validator registry, a shared JWT secret, a genesis prefund
# file derived from the validators' own public keys, and one node process per
# validator. `verify` then asserts network health, peer-mesh formation and
# cross-node block agreement — the multi-host evidence the capability register
# asks for, runnable on one machine.
#
#   scripts/devnet/localnet.sh up --validators 4
#   scripts/devnet/localnet.sh verify
#   scripts/devnet/localnet.sh status
#   scripts/devnet/localnet.sh logs node-2
#   scripts/devnet/localnet.sh down
#
# Nothing here weakens production defaults: nodes run in network mode `dev` on a
# loopback address, and the single-node development mode is never enabled.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd "$SCRIPT_DIR/../.." && pwd)

COMMAND=""
VALIDATORS=4
BASE_DIR="${BLEEP_LOCALNET_DIR:-$ROOT_DIR/.bleep-localnet}"
NODE_BIN="${BLEEP_NODE_BIN:-}"
KEYGEN_BIN=""
NETWORK="${BLEEP_LOCALNET_NETWORK:-dev}"
CHAIN_ID="${BLEEP_CHAIN_ID:-BLEEP-Testnet}"
STAKE="${BLEEP_VALIDATOR_STAKE:-1000000}"
GENESIS_FUND="1000000000000"   # 10_000 BLEEP in micro-BLEEP per validator
P2P_BASE_PORT="${BLEEP_LOCALNET_P2P_PORT:-7700}"
RPC_BASE_PORT="${BLEEP_LOCALNET_RPC_PORT:-8545}"
UP_TIMEOUT=180
FRESH=0
DRY_RUN=0
TARGET=""                       # node index for `start` / `kill`
KILL_TARGET=""                  # node index that `chaos` stops
CHAOS_TIMEOUT=180
CHAOS_REPORT=""                 # defaults to <base-dir>/chaos-report.json
declare -a EXTRA_ENV=()
declare -a VERIFY_EXTRA=()

usage() {
  cat <<'EOF'
Usage: localnet.sh <command> [options]

Commands:
  up        Generate keys + registry + genesis prefund, then start N validator nodes
  down      Stop every node started by `up` (SIGTERM, then SIGKILL after a grace period)
  status    Print per-node health, height, peer count and process state
  verify    Assert liveness, peer-mesh formation and cross-node block agreement
  chaos     Kill one validator, assert the survivors keep finalising, restart it and
            assert it re-syncs to the survivors' tip (see chaos_localnet.py)
  report    Write a finality report for the current run (finality_report.py)
  start     Start one stopped node against its existing state (localnet.sh start 3)
  kill      Stop one node without touching the others (localnet.sh kill 3)
  logs      Print a node log (default: every node, last 80 lines each)
  reset     `down`, then delete the run directory
  env       Print the environment a node would be started with (secrets included)

Options:
  --validators N      Validator count (default 4, minimum 3)
  --base-dir DIR      Run directory (default .bleep-localnet)
  --binary PATH       Node binary (default target/release/bleep, else target/debug/bleep)
  --network MODE      BLEEP_NETWORK_MODE (default dev)
  --chain-id ID       Chain id written to genesis (default BLEEP-Testnet)
  --stake MICRO       Validator stake, micro-BLEEP (default 1000000)
  --genesis-fund N    Genesis prefund per validator, micro-BLEEP (default 1000000000000)
  --p2p-port PORT     First P2P port (default 7700; node N uses PORT+N)
  --rpc-port PORT     First RPC port (default 8545; node N uses PORT+N)
  --set KEY=VALUE     Extra environment variable for every node (repeatable)
  --timeout SECS      Startup wait budget for `up` (default 180)
  --min-height N      Blocks required beyond genesis before `verify` checks agreement (default 2)
  --kill N            Validator index that `chaos` stops (default: the last validator)
  --chaos-timeout S   Budget for one chaos phase, e.g. survivor progress or catch-up (default 180)
  --chaos-report P    Where `chaos` writes its JSON report (default <base-dir>/chaos-report.json)
  --allow-partial-mesh  `verify` warns instead of failing when the peer mesh is incomplete
  --fresh             Delete existing state before starting
  --dry-run           Print the plan and the generated layout, start nothing
  -h, --help          This text
EOF
}

log()  { printf '[localnet] %s\n' "$*"; }
warn() { printf '[localnet] warning: %s\n' "$*" >&2; }
die()  { printf '[localnet] error: %s\n' "$*" >&2; exit 1; }

while (($#)); do
  case "$1" in
    up|down|status|verify|chaos|report|start|kill|logs|reset|env) COMMAND=$1; shift ;;
    --validators)   VALIDATORS=${2:?missing value}; shift 2 ;;
    --base-dir)     BASE_DIR=${2:?missing value}; shift 2 ;;
    --binary)       NODE_BIN=${2:?missing value}; shift 2 ;;
    --network)      NETWORK=${2:?missing value}; shift 2 ;;
    --chain-id)     CHAIN_ID=${2:?missing value}; shift 2 ;;
    --stake)        STAKE=${2:?missing value}; shift 2 ;;
    --genesis-fund) GENESIS_FUND=${2:?missing value}; shift 2 ;;
    --p2p-port)     P2P_BASE_PORT=${2:?missing value}; shift 2 ;;
    --rpc-port)     RPC_BASE_PORT=${2:?missing value}; shift 2 ;;
    --set)          EXTRA_ENV+=("${2:?missing value}"); shift 2 ;;
    --timeout)      UP_TIMEOUT=${2:?missing value}; shift 2 ;;
    --min-height)   VERIFY_EXTRA+=(--min-height "${2:?missing value}"); shift 2 ;;
    --kill)         KILL_TARGET=${2:?missing value}; shift 2 ;;
    --chaos-timeout) CHAOS_TIMEOUT=${2:?missing value}; shift 2 ;;
    --chaos-report) CHAOS_REPORT=${2:?missing value}; shift 2 ;;
    --allow-partial-mesh) VERIFY_EXTRA+=(--allow-partial-mesh); shift ;;
    --fresh)        FRESH=1; shift ;;
    --dry-run)      DRY_RUN=1; shift ;;
    -h|--help)      usage; exit 0 ;;
    [0-9]*)         TARGET=$1; shift ;;
    node-*|*)       LOG_TARGET=$1; shift ;;
  esac
done

[[ -n "$COMMAND" ]] || { usage; exit 1; }
case "$COMMAND" in
  start|kill)
    [[ "$TARGET" =~ ^[0-9]+$ ]] || die "$COMMAND needs a validator index, e.g. 'localnet.sh $COMMAND 3'"
    ((TARGET >= 1 && TARGET <= VALIDATORS)) || die "validator $TARGET is outside 1..$VALIDATORS"
    ;;
esac
[[ "$VALIDATORS" =~ ^[0-9]+$ ]] || die "--validators must be a number"
((VALIDATORS >= 3)) || die "a private multi-validator registry needs at least 3 validators (got $VALIDATORS)"
[[ "$STAKE" =~ ^[0-9]+$ ]] || die "--stake must be an integer number of micro-BLEEP"
[[ "$GENESIS_FUND" =~ ^[0-9]+$ ]] || die "--genesis-fund must be an integer number of micro-BLEEP"

layout_env="$BASE_DIR/layout.env"
state_dirs() { local i; for ((i = 1; i <= VALIDATORS; i++)); do printf '%s\n' "$BASE_DIR/node-$i/state"; done; }
# node-1 takes the base port; node N takes base + N - 1.
node_p2p_port() { printf '%s' "$((P2P_BASE_PORT + $1 - 1))"; }
node_rpc_port() { printf '%s' "$((RPC_BASE_PORT + $1 - 1))"; }
node_dir()  { printf '%s' "$BASE_DIR/node-$1"; }
node_pidfile() { printf '%s' "$BASE_DIR/node-$1/bleep.pid"; }
node_logfile() { printf '%s' "$BASE_DIR/node-$1/bleep.log"; }

resolve_binaries() {
  if [[ -z "$NODE_BIN" ]]; then
    if [[ -x "$ROOT_DIR/target/release/bleep" ]]; then
      NODE_BIN="$ROOT_DIR/target/release/bleep"
    elif [[ -x "$ROOT_DIR/target/debug/bleep" ]]; then
      NODE_BIN="$ROOT_DIR/target/debug/bleep"
    else
      die "no node binary found: build one with 'cargo build --release --bin bleep' or pass --binary"
    fi
  fi
  [[ -x "$NODE_BIN" ]] || die "node binary is not executable: $NODE_BIN"
  KEYGEN_BIN="$(dirname "$NODE_BIN")/bleep-validator-keygen"
  [[ -x "$KEYGEN_BIN" ]] || die "key generation binary is missing next to the node binary: $KEYGEN_BIN"
}

load_layout() {
  [[ -f "$layout_env" ]] || die "no network in $BASE_DIR — run 'localnet.sh up' first"
  # shellcheck disable=SC1090
  . "$layout_env"
  VALIDATORS=${LAYOUT_VALIDATORS:?layout is missing LAYOUT_VALIDATORS}
  P2P_BASE_PORT=${LAYOUT_P2P_BASE:?layout is missing LAYOUT_P2P_BASE}
  RPC_BASE_PORT=${LAYOUT_RPC_BASE:?layout is missing LAYOUT_RPC_BASE}
}

port_free() {
  local port=$1
  if command -v ss >/dev/null 2>&1; then
    ! ss -H -ltn "sport = :$port" 2>/dev/null | grep -q .
  elif command -v lsof >/dev/null 2>&1; then
    ! lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1
  else
    return 0
  fi
}

# Derive the BLEEP1 account address from a SPHINCS+ public key file.
# Mirrors bleep_crypto::tx_signer::derive_account_address:
#   SHA256( domain || len_le_u64 || pk ), then SHA256 of that digest, first 20 bytes.
derive_address() {
  python3 - "$1" <<'PY'
import hashlib, sys, pathlib
pk = bytes.fromhex(pathlib.Path(sys.argv[1]).read_text().strip())
domain = b"BLEEP:ACCOUNT:ADDRESS:V1\x00"
first = hashlib.sha256(domain + len(pk).to_bytes(8, "little") + pk).digest()
print("BLEEP1" + hashlib.sha256(first).digest()[:20].hex())
PY
}

write_genesis_prefund() {
  local out=$1; shift
  python3 - "$out" "$CHAIN_ID" "$GENESIS_FUND" "$@" <<'PY'
import json, sys, pathlib
out, chain_id, balance = sys.argv[1], sys.argv[2], sys.argv[3]
accounts = [{"address": a, "balance_micro": balance} for a in sys.argv[4:]]
pathlib.Path(out).write_text(json.dumps({"chain_id": chain_id, "accounts": accounts}, indent=2) + "\n")
PY
}

node_env() {
  local i=$1 self_p2p self_rpc seeds=""
  self_p2p="127.0.0.1:$(node_p2p_port "$i")"
  self_rpc="127.0.0.1:$(node_rpc_port "$i")"
  local j
  for ((j = 1; j <= VALIDATORS; j++)); do
    [[ "$j" == "$i" ]] && continue
    seeds+="${seeds:+,}127.0.0.1:$(node_p2p_port "$j")"
  done
  cat <<EOF
BLEEP_NETWORK_MODE=$NETWORK
BLEEP_CHAIN_ID=$CHAIN_ID
BLEEP_STATE_DIR=$(node_dir "$i")/state
BLEEP_P2P_LISTEN_ADDR=$self_p2p
BLEEP_P2P_SEEDS=$seeds
BLEEP_RPC_LISTEN_ADDR=$self_rpc
BLEEP_JWT_SECRET=$LAYOUT_JWT_SECRET
BLEEP_VALIDATOR_REGISTRY_SNAPSHOT=$BASE_DIR/validators.registry
BLEEP_VALIDATOR_REGISTRY_SHA256=$LAYOUT_REGISTRY_SHA
BLEEP_GENESIS_PREFUND_FILE=$BASE_DIR/genesis-prefund.json
# View change stays off: enabling it currently freezes finality after a validator
# restart (votes never reach quorum; observed 2026-12-28, see the findings section of
# PRODUCTION-READINESS-PLAN.md). Pass --set BLEEP_ENABLE_VIEW_CHANGE=true to study it.
BLEEP_FAUCET_ENABLED=false
BLEEP_SNAPSHOT_INTERVAL=200
BLEEP_SNAPSHOT_RETAIN=3
EOF
  # Loopback networks cannot rely on NTP for the clock-drift guard.
  if [[ "$self_p2p" == 127.0.0.1:* || "$self_p2p" == localhost:* ]]; then
    printf 'BLEEP_PRIVATE_LOOPBACK_CLOCK_OVERRIDE=true\n'
  fi
  local extra
  for extra in "${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"}"; do printf '%s\n' "$extra"; done
}

cmd_env() {
  load_layout
  local i
  for ((i = 1; i <= VALIDATORS; i++)); do
    printf -- '--- node-%s ---\n' "$i"
    node_env "$i"
  done
}

# Start one node from the persisted layout. `fresh` truncates its log and is used
# by `up`; a restart appends a marker line so a reader can tell the two runs apart.
start_node() {
  local i=$1 mode=${2:-restart} logfile envfile
  logfile=$(node_logfile "$i")
  envfile="$(node_dir "$i")/node.env"
  mkdir -p "$(node_dir "$i")"
  node_env "$i" > "$envfile"
  chmod 600 "$envfile" 2>/dev/null || true
  if [[ "$mode" == "fresh" ]]; then
    : > "$logfile"
  else
    printf '=== restart at %s ===\n' "$(date -u +%FT%TZ)" >> "$logfile"
  fi
  (
    set -a
    # shellcheck disable=SC1090
    . "$envfile"
    set +a
    nohup "$NODE_BIN" >>"$logfile" 2>&1 &
    printf '%s\n' "$!" > "$(node_pidfile "$i")"
  )
  log "node-$i started (pid $(cat "$(node_pidfile "$i")"), p2p $(node_p2p_port "$i"), rpc $(node_rpc_port "$i"))"
}

# Stop one node: SIGTERM, then SIGKILL after a grace period. Returns 0 whether or
# not it was running, so callers can be idempotent.
stop_node() {
  local i=$1 pidfile pid waited=0
  pidfile=$(node_pidfile "$i")
  [[ -f "$pidfile" ]] || return 0
  pid=$(cat "$pidfile" 2>/dev/null || true)
  if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    while kill -0 "$pid" 2>/dev/null && ((waited < 20)); do sleep 1; waited=$((waited + 1)); done
    if kill -0 "$pid" 2>/dev/null; then
      warn "node-$i did not stop within 20s; sending SIGKILL"
      kill -KILL "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$pidfile"
  return 0
}

# Wait until one node answers /rpc/health.
wait_node_healthy() {
  local i=$1 budget=${2:-60} waited=0
  while ((waited < budget)); do
    if curl -fsS --max-time 2 "http://127.0.0.1:$(node_rpc_port "$i")/rpc/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
    waited=$((waited + 1))
  done
  return 1
}

cmd_up() {
  resolve_binaries
  mkdir -p "$BASE_DIR"

  if [[ "$FRESH" == 1 || ! -f "$layout_env" ]]; then
    cmd_down || true
    if [[ "$FRESH" == 1 ]]; then
      log "clearing $BASE_DIR"
      rm -rf "${BASE_DIR:?}"/node-* "$BASE_DIR"/validators.registry "$BASE_DIR"/genesis-prefund.json "$layout_env"
    fi
  elif pgrep -f -- "$BASE_DIR/node-.*/bleep.pid" >/dev/null 2>&1; then
    die "a network already appears to be running in $BASE_DIR — run 'localnet.sh down' first"
  fi

  local total_ports=$((VALIDATORS * 2)) i port busy=0
  for ((i = 1; i <= VALIDATORS; i++)); do
    for port in "$(node_p2p_port "$i")" "$(node_rpc_port "$i")"; do
      if ! port_free "$port"; then
        warn "port $port is already in use"
        busy=1
      fi
    done
  done
  ((busy == 0)) || die "$total_ports ports must be free before starting"

  if [[ "$DRY_RUN" == 1 ]]; then
    # Placeholders only: a dry run starts nothing, so no secret or registry hash exists yet.
    : "${LAYOUT_REGISTRY_SHA:=<generated-at-up>}"
    : "${LAYOUT_JWT_SECRET:=<generated-at-up>}"
    log "dry run: $VALIDATORS validators, p2p $(node_p2p_port 1)-$(node_p2p_port "$VALIDATORS"), rpc $(node_rpc_port 1)-$(node_rpc_port "$VALIDATORS")"
    log "dry run: state, keys and logs under $BASE_DIR"
    for ((i = 1; i <= VALIDATORS; i++)); do
      printf -- '--- node-%s environment ---\n' "$i"
      node_env "$i"
    done
    return 0
  fi

  # 1. Per-validator PQ key material.
  for ((i = 1; i <= VALIDATORS; i++)); do
    mkdir -p "$(node_dir "$i")"
    local result
    result=$("$KEYGEN_BIN" "$(node_dir "$i")/state")
    [[ "$result" == "created" || "$result" == "existing" ]] || die "keygen for node-$i returned '$result'"
    log "node-$i keys: $result"
  done

  # 2. Pinned validator registry (the node refuses to start without the hash).
  local registry_out
  # shellcheck disable=SC2046
  registry_out=$("$KEYGEN_BIN" local-registry "$BASE_DIR/validators.registry" $(state_dirs))
  LAYOUT_REGISTRY_SHA=$(printf '%s\n' "$registry_out" | sed -n 's/^BLEEP_VALIDATOR_REGISTRY_SHA256=//p')
  [[ -n "$LAYOUT_REGISTRY_SHA" ]] || die "keygen did not print a registry hash"

  # 3. Shared JWT secret (identical on every node so one session works network-wide).
  LAYOUT_JWT_SECRET=$(openssl rand -base64 48)

  # 4. Genesis prefund for the validators' own accounts.
  local addresses=() address
  for ((i = 1; i <= VALIDATORS; i++)); do
    address=$(derive_address "$(node_dir "$i")/state/keys/sphincs.public")
    addresses+=("$address")
    printf '%s\n' "$address" > "$(node_dir "$i")/address"
  done
  if ((GENESIS_FUND > 0)); then
    write_genesis_prefund "$BASE_DIR/genesis-prefund.json" "${addresses[@]}"
    log "genesis prefund: $VALIDATORS accounts x $GENESIS_FUND micro-BLEEP"
  else
    rm -f "$BASE_DIR/genesis-prefund.json"
  fi

  # 5. Persist the layout so every later command agrees with `up`.
  umask 077
  {
    printf 'LAYOUT_VALIDATORS=%s\n' "$VALIDATORS"
    printf 'LAYOUT_P2P_BASE=%s\n' "$P2P_BASE_PORT"
    printf 'LAYOUT_RPC_BASE=%s\n' "$RPC_BASE_PORT"
    printf 'LAYOUT_REGISTRY_SHA=%s\n' "$LAYOUT_REGISTRY_SHA"
    printf 'LAYOUT_JWT_SECRET=%s\n' "$LAYOUT_JWT_SECRET"
    printf 'LAYOUT_CHAIN_ID=%s\n' "$CHAIN_ID"
  } > "$layout_env"

  # 6. Start one node per validator.
  for ((i = 1; i <= VALIDATORS; i++)); do
    start_node "$i" fresh
  done

  # 7. Wait for every node to answer health checks.
  local waited=0
  while ((waited < UP_TIMEOUT)); do
    local healthy=0
    for ((i = 1; i <= VALIDATORS; i++)); do
      if curl -fsS --max-time 2 "http://127.0.0.1:$(node_rpc_port "$i")/rpc/health" >/dev/null 2>&1; then
        healthy=$((healthy + 1))
      fi
    done
    if ((healthy == VALIDATORS)); then
      log "all $VALIDATORS nodes are healthy after ${waited}s"
      "${SCRIPT_DIR}/localnet.sh" status --base-dir "$BASE_DIR" || true
      return 0
    fi
    sleep 2
    waited=$((waited + 2))
  done

  warn "not all nodes became healthy within ${UP_TIMEOUT}s — check 'localnet.sh logs'"
  "${SCRIPT_DIR}/localnet.sh" status --base-dir "$BASE_DIR" || true
  return 1
}

cmd_down() {
  [[ -d "$BASE_DIR" ]] || { log "nothing to stop"; return 0; }
  local i running=0 stopped=0
  for ((i = 1; i <= VALIDATORS; i++)); do
    local pidfile; pidfile=$(node_pidfile "$i")
    if [[ -f "$pidfile" ]] && kill -0 "$(cat "$pidfile" 2>/dev/null || echo 0)" 2>/dev/null; then
      running=$((running + 1))
    fi
    stop_node "$i"
  done
  stopped=$running
  log "stopped $stopped node(s)"
}

cmd_kill() {
  local pidfile; pidfile=$(node_pidfile "$TARGET")
  if [[ ! -f "$pidfile" ]] || ! kill -0 "$(cat "$pidfile" 2>/dev/null || echo 0)" 2>/dev/null; then
    die "node-$TARGET is not running"
  fi
  stop_node "$TARGET"
  log "node-$TARGET stopped"
  cmd_status
}

cmd_start() {
  local pidfile; pidfile=$(node_pidfile "$TARGET")
  if [[ -f "$pidfile" ]] && kill -0 "$(cat "$pidfile" 2>/dev/null || echo 0)" 2>/dev/null; then
    die "node-$TARGET is already running (pid $(cat "$pidfile"))"
  fi
  start_node "$TARGET" restart
  wait_node_healthy "$TARGET" "$UP_TIMEOUT" || {
    cmd_status
    die "node-$TARGET did not answer /rpc/health within ${UP_TIMEOUT}s"
  }
  log "node-$TARGET is healthy again"
  cmd_status
}

cmd_chaos() {
  [[ -f "$layout_env" ]] || die "no network in $BASE_DIR — run 'localnet.sh up' first"
  local report=${CHAOS_REPORT:-$BASE_DIR/chaos-report.json}
  python3 "$SCRIPT_DIR/chaos_localnet.py" \
    --base-dir "$BASE_DIR" \
    --validators "$VALIDATORS" \
    --rpc-base "$RPC_BASE_PORT" \
    --script "$SCRIPT_DIR/localnet.sh" \
    --timeout "$CHAOS_TIMEOUT" \
    --report "$report" \
    ${KILL_TARGET:+--kill "$KILL_TARGET"}
}

cmd_report() {
  [[ -f "$layout_env" ]] || die "no network in $BASE_DIR — run 'localnet.sh up' first"
  python3 "$SCRIPT_DIR/finality_report.py" \
    --base-dir "$BASE_DIR" \
    --validators "$VALIDATORS" \
    --rpc-base "$RPC_BASE_PORT" \
    --out "${REPORT_OUT:-$BASE_DIR/finality-report.json}"
}

cmd_status() {
  [[ -d "$BASE_DIR" ]] || die "no network in $BASE_DIR"
  local i pidfile pid row
  printf '%-8s %-7s %-8s %-7s %-6s %-8s %s\n' NODE PID STATE HEIGHT PEERS TIP_AGE RPC
  for ((i = 1; i <= VALIDATORS; i++)); do
    pidfile=$(node_pidfile "$i"); pid=""
    [[ -f "$pidfile" ]] && pid=$(cat "$pidfile" 2>/dev/null || true)
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      row=$(curl -fsS --max-time 2 "http://127.0.0.1:$(node_rpc_port "$i")/rpc/health" 2>/dev/null \
        | python3 -c 'import json, sys
try:
    state = json.load(sys.stdin)
except Exception:
    print("unparsable - - -"); raise SystemExit
print("{} {} {} {}".format(state.get("status", "?"), state.get("height", "-"), state.get("peers", "-"), state.get("tip_age_secs", "-")))' 2>/dev/null) || row="unreachable - - -"
      read -r health_state height peers tip_age <<< "$row"
      printf '%-8s %-7s %-8s %-7s %-6s %-8s %s\n' "node-$i" "$pid" "$health_state" "$height" "$peers" "$tip_age" "127.0.0.1:$(node_rpc_port "$i")"
    else
      printf '%-8s %-7s %-8s %-7s %-6s %-8s %s\n' "node-$i" "${pid:-none}" "stopped" "-" "-" "-" "127.0.0.1:$(node_rpc_port "$i")"
    fi
  done
}

cmd_verify() {
  [[ -f "$layout_env" ]] || die "no network in $BASE_DIR — run 'localnet.sh up' first"
  python3 "$SCRIPT_DIR/verify_localnet.py" --base-dir "$BASE_DIR" --validators "$VALIDATORS" --rpc-base "$RPC_BASE_PORT" \
    "${VERIFY_EXTRA[@]+"${VERIFY_EXTRA[@]}"}"
}

cmd_logs() {
  local i
  if [[ -n "${LOG_TARGET:-}" ]]; then
    i=${LOG_TARGET#node-}
    [[ -f "$(node_logfile "$i")" ]] || die "no log for $LOG_TARGET"
    tail -n 120 "$(node_logfile "$i")"
    return 0
  fi
  for ((i = 1; i <= VALIDATORS; i++)); do
    printf -- '=== node-%s (%s) ===\n' "$i" "$(node_logfile "$i")"
    [[ -f "$(node_logfile "$i")" ]] && tail -n 40 "$(node_logfile "$i")" || printf '(no log)\n'
    printf '\n'
  done
}

cmd_reset() {
  cmd_down || true
  rm -rf "${BASE_DIR:?}"
  log "removed $BASE_DIR"
}

case "$COMMAND" in
  up)     cmd_up ;;
  down)   load_layout; cmd_down ;;
  status) load_layout; cmd_status ;;
  verify) load_layout; cmd_verify ;;
  chaos)  load_layout; resolve_binaries; cmd_chaos ;;
  report) load_layout; cmd_report ;;
  start)  load_layout; resolve_binaries; cmd_start ;;
  kill)   load_layout; cmd_kill ;;
  logs)   load_layout; cmd_logs ;;
  reset)  load_layout 2>/dev/null || true; cmd_reset ;;
  env)    cmd_env ;;
esac
