#!/usr/bin/env bash
# Run the SDK consumer example against a single-validator devnet, with trust
# taken from the devnet's own genesis record.
set -euo pipefail

verad="${1:?usage: run-sdk-consumer.sh <verad> <example-binary>}"
example="${2:?usage: run-sdk-consumer.sh <verad> <example-binary>}"
port="${SDK_CONSUMER_RPC_PORT:-18645}"
data="$(mktemp -d)"
log="$data/devnet.log"

"$verad" --data-dir "$data/node" devnet --rpc-port "$port" >"$log" 2>&1 &
devnet=$!
cleanup() {
  kill "$devnet" 2>/dev/null || true
  wait "$devnet" 2>/dev/null || true
  rm -rf "$data"
}
trap cleanup EXIT

genesis="$data/node/devnet-genesis.json"
for _ in $(seq 1 120); do
  if [ -s "$genesis" ] && curl -sf -o /dev/null -H 'content-type: application/json' \
      --data '{"jsonrpc":"2.0","id":1,"method":"vera_nodeStatus","params":[]}' \
      "http://127.0.0.1:$port"; then
    break
  fi
  if ! kill -0 "$devnet" 2>/dev/null; then
    cat "$log"
    exit 1
  fi
  sleep 1
done

if ! "$example" "http://127.0.0.1:$port" "ws://127.0.0.1:$port" "$genesis"; then
  tail -n 100 "$log"
  exit 1
fi
