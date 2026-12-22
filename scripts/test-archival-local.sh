#!/usr/bin/env bash
# Run a disposable protocol-30 Stellar validator and RPC on loopback.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
mode="${1:-}"
if [[ $# -gt 1 || -n "$mode" && "$mode" != --core-v2 && "$mode" != --delegation ]]; then
  printf 'Usage: %s [--core-v2 | --delegation]\n' "$0" >&2
  exit 2
fi

core="$(command -v stellar-core)"
stellar_rpc="$(command -v stellar-rpc)"
stellar_xdr="$(command -v stellar-xdr)"
if [[ "$mode" == --core-v2 || "$mode" == --delegation ]]; then
  passphrase='Test SDF Network ; September 2015'
  target="${CARGO_TARGET_DIR:-experiments/bls12-381/target}"
  [[ "$target" = /* ]] || target="$PWD/$target"
  cargo build --manifest-path experiments/bls12-381/Cargo.toml --target-dir "$target" --release --target wasm32v1-none --locked --lib
  cargo build --manifest-path experiments/bls12-381/Cargo.toml --target-dir "$target" --locked --release -p zyronix-bls-prover
  minimum_ttl=110
  if [[ "$mode" == --delegation ]]; then
    cargo build --manifest-path experiments/bls12-381/Cargo.toml --target-dir "$target" --release --target wasm32v1-none --locked \
      -p zyronix-agent-passport -p zyronix-review-delegation
    minimum_ttl=160
  fi
else
  passphrase='Standalone Network ; February 2017'
  target="${CARGO_TARGET_DIR:-target}"
  [[ "$target" = /* ]] || target="$PWD/$target"
  cargo build --release --target wasm32v1-none --locked -p zyronix-contract
  cargo build --locked -p zyronix-prover
  minimum_ttl=35
fi
npm run --silent build

work="$(mktemp -d "${TMPDIR:-/tmp}/zyronix-archival.XXXXXXXX")"
pids=()
cleanup() {
  local code=$?
  if (("${#pids[@]}")); then
    kill "${pids[@]}" 2>/dev/null || true
    wait "${pids[@]}" 2>/dev/null || true
  fi
  if ((code)); then
    for log in core rpc archive; do
      if [[ -f "$work/$log.log" ]]; then
        printf '\n%s log tail\n' "$log" >&2
        tail -n 30 "$work/$log.log" | sed -E 's/S[A-Z2-7]{55}/[secret redacted]/g' >&2
      fi
    done
  fi
  if [[ "${ZYRONIX_KEEP_ARCHIVAL_WORK:-0}" == 1 ]]; then
    printf 'Local test state retained at %s\n' "$work" >&2
  else
    rm -rf -- "$work"
  fi
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

read -r core_port peer_port archive_port rpc_port captive_port captive_peer query_port < <(
  python3 - <<'PY'
import socket
sockets = [socket.socket() for _ in range(7)]
for listener in sockets:
    listener.bind(("127.0.0.1", 0))
print(*(listener.getsockname()[1] for listener in sockets))
PY
)
read -r source secret validator validator_secret < <(
  node --input-type=module - "$passphrase" <<'JS'
import { createHash } from "node:crypto";
import { Keypair } from "@stellar/stellar-sdk";
const root = Keypair.fromRawEd25519Seed(createHash("sha256").update(process.argv[2]).digest());
const validator = Keypair.random();
console.log(root.publicKey(), root.secret(), validator.publicKey(), validator.secret());
JS
)
mkdir -p "$work"/{archive,buckets,captive,demo}

cat > "$work/core.cfg" <<CFG
HTTP_PORT=$core_port
LOG_FILE_PATH="$work/core-file.log"
PEER_PORT=$peer_port
PUBLIC_HTTP_PORT=false
MANUAL_CLOSE=false
ARTIFICIALLY_ACCELERATE_TIME_FOR_TESTING=true
NETWORK_PASSPHRASE="$passphrase"
NODE_SEED="$validator_secret self"
NODE_IS_VALIDATOR=true
DATABASE="sqlite3://$work/core.db"
BUCKET_DIR_PATH="$work/buckets"
FAILURE_SAFETY=0
UNSAFE_QUORUM=true
[QUORUM_SET]
THRESHOLD_PERCENT=100
VALIDATORS=["\$self"]
[HISTORY.archival_test]
get="cp $work/archive/{0} {1}"
put="cp {0} $work/archive/{1}"
mkdir="mkdir -p $work/archive/{0}"
CFG
cat > "$work/captive.cfg" <<CFG
PEER_PORT=$captive_peer
LOG_FILE_PATH="$work/captive-file.log"
ARTIFICIALLY_ACCELERATE_TIME_FOR_TESTING=true
UNSAFE_QUORUM=true
FAILURE_SAFETY=0
ENABLE_SOROBAN_DIAGNOSTIC_EVENTS=true
ENABLE_DIAGNOSTICS_FOR_TX_SUBMISSION=true
[[VALIDATORS]]
NAME="local_core"
HOME_DOMAIN="core.local"
PUBLIC_KEY="$validator"
ADDRESS="127.0.0.1:$peer_port"
QUALITY="MEDIUM"
CFG
cat > "$work/rpc.cfg" <<CFG
ENDPOINT="127.0.0.1:$rpc_port"
NETWORK_PASSPHRASE="$passphrase"
STELLAR_CORE_URL="http://127.0.0.1:$core_port"
STELLAR_CORE_BINARY_PATH="$core"
CAPTIVE_CORE_CONFIG_PATH="$work/captive.cfg"
CAPTIVE_CORE_STORAGE_PATH="$work/captive"
CAPTIVE_CORE_USE_DB=true
STELLAR_CAPTIVE_CORE_HTTP_PORT=$captive_port
STELLAR_CAPTIVE_CORE_HTTP_QUERY_PORT=$query_port
HISTORY_ARCHIVE_URLS=["http://127.0.0.1:$archive_port"]
DB_PATH="$work/rpc.sqlite"
MAX_HEALTHY_LEDGER_LATENCY="10s"
CFG

local_curl() { curl --noproxy '*' -fsS --max-time 3 "$@"; }
await_ok() {
  local attempt
  for ((attempt=0; attempt<90; attempt++)); do
    if "$@"; then return; fi
    sleep 1
  done
  printf 'Timed out waiting for %s\n' "$1" >&2
  return 1
}

"$core" --conf "$work/core.cfg" new-db > "$work/core.log" 2>&1
"$core" --conf "$work/core.cfg" new-hist archival_test >> "$work/core.log" 2>&1
"$core" --conf "$work/core.cfg" run >> "$work/core.log" 2>&1 &
pids+=("$!")
python3 -m http.server "$archive_port" --bind 127.0.0.1 --directory "$work/archive" > "$work/archive.log" 2>&1 &
pids+=("$!")
core_responds() { local_curl "http://127.0.0.1:$core_port/info" 2>/dev/null | jq -e '.info.ledger.num >= 2' >/dev/null; }
await_ok core_responds
local_curl "http://127.0.0.1:$core_port/upgrades?mode=set&upgradetime=1970-01-01T00:00:00Z&protocolversion=30&basereserve=5000000" >/dev/null
core_at_protocol() { local_curl "http://127.0.0.1:$core_port/info" | jq -e '.info.ledger.version == 30' >/dev/null; }
await_ok core_at_protocol
printf 'Local Stellar Core reached protocol 30.\n' >&2

# Use the same resource limits as Quickstart p30 and shorten the persistent TTL for this test.
settings_url='https://raw.githubusercontent.com/stellar/quickstart/0b0244199799fa11ed2fb1b052209889bfed4487/local/core/etc/config-settings/p30/testnet.json'
if [[ -n "${ZYRONIX_P30_SETTINGS:-}" ]]; then
  cp -- "$ZYRONIX_P30_SETTINGS" "$work/settings.json"
else
  curl --fail --silent --show-error --max-time 30 "$settings_url" -o "$work/settings.json"
fi
printf 'b94c61613be7d5cf6536173534d7bcfc7b83e2a1753a54d532c210b7189839f1  %s\n' "$work/settings.json" | sha256sum --check --status
jq --argjson minimum_ttl "$minimum_ttl" '
  .updated_entry |= map(select(
    has("state_archival") or has("contract_compute_v0") or has("contract_ledger_cost_v0")
    or has("contract_bandwidth_v0") or has("contract_events_v0") or has("contract_max_size_bytes")
    or has("contract_data_entry_size_bytes") or has("contract_ledger_cost_ext_v0")
  ))
  | (.updated_entry[] | select(has("state_archival")) | .state_archival.min_persistent_ttl) = $minimum_ttl
' "$work/settings.json" > "$work/test-settings.json"
settings_xdr="$("$stellar_xdr" encode --type ConfigUpgradeSet < "$work/test-settings.json")"
mapfile -t upgrade < <(printf '%s\n' "$secret" | "$core" get-settings-upgrade-txs "$source" 0 "$passphrase" --xdr "$settings_xdr" --signtxs)
if (("${#upgrade[@]}" != 7 && "${#upgrade[@]}" != 9)); then
  printf 'Unexpected output from get-settings-upgrade-txs\n' >&2
  exit 1
fi
completed_txs() {
  local_curl "http://127.0.0.1:$core_port/metrics" | jq -e --argjson target "$1" '.metrics."ledger.transaction.count".count >= $target' >/dev/null
}
for ((i=0; i<${#upgrade[@]}-1; i+=2)); do
  response="$(local_curl -G "http://127.0.0.1:$core_port/tx" --data-urlencode "blob=${upgrade[i]}")"
  if ! jq -e '.status == "PENDING"' <<< "$response" >/dev/null; then
    printf 'Configuration transaction %s rejected: %s\n' "$((i/2+1))" "$response" >&2
    exit 1
  fi
  await_ok completed_txs "$((i/2+1))"
done
local_curl -G "http://127.0.0.1:$core_port/upgrades?mode=set&upgradetime=1970-01-01T00:00:00Z" \
  --data-urlencode "configupgradesetkey=${upgrade[-1]}" >/dev/null
settings_active() {
  local_curl "http://127.0.0.1:$core_port/sorobaninfo" | jq -e --argjson minimum_ttl "$minimum_ttl" '.state_archival.min_persistent_ttl == $minimum_ttl' >/dev/null
}
await_ok settings_active
archive_ready() {
  local_curl "http://127.0.0.1:$archive_port/.well-known/stellar-history.json" 2>/dev/null | jq -e '.currentLedger >= 63' >/dev/null
}
await_ok archive_ready
env -u NETWORK "$stellar_rpc" --config-path="$work/rpc.cfg" > "$work/rpc.log" 2>&1 &
pids+=("$!")
rpc_ready() {
  local_curl "http://127.0.0.1:$rpc_port/" -H 'Content-Type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' 2>/dev/null | jq -e '.result.status == "healthy"' >/dev/null
}
await_ok rpc_ready

export ZYRONIX_NETWORK_PASSPHRASE="$passphrase"
export ZYRONIX_RPC_URL="http://127.0.0.1:$rpc_port"
export ZYRONIX_SOURCE_SECRET="$secret"
if [[ "$mode" == --delegation ]]; then
  revision="$(git rev-parse HEAD)"
  export ZYRONIX_PASSPORT_WASM="$target/wasm32v1-none/release/zyronix_agent_passport.wasm"
  export ZYRONIX_DELEGATION_WASM="$target/wasm32v1-none/release/zyronix_review_delegation.wasm"
  (cd experiments/bls12-381 && node testnet-demo.mjs "$target/wasm32v1-none/release/zyronix_bls_experiment.wasm" \
    "$target/release/zyronix-bls-prover" "$work/delegation" "$revision" --local-delegation > "$work/delegation-receipt.json")
  jq '.recovery' "$work/delegation-receipt.json"
elif [[ "$mode" == --core-v2 ]]; then
  revision="$(git rev-parse HEAD)"
  (cd experiments/bls12-381 && node testnet-demo.mjs "$target/wasm32v1-none/release/zyronix_bls_experiment.wasm" \
    "$target/release/zyronix-bls-prover" "$work/core-v2" "$revision" --local-challenge > "$work/challenge-receipt.json")
  node scripts/test-core-v2-archival.mjs "$work/core-v2"
else
  node dist/cli/main.js demo "$target/wasm32v1-none/release/zyronix_contract.wasm" \
    "$target/debug/zyronix-prover" "$work/demo" > "$work/receipt.json"
  node scripts/test-archival.mjs "$work/receipt.json"
fi
