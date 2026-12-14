#!/usr/bin/env bash
# wire.sh — the spore swarm and mycelium holder records, end to end, as separate
# processes on loopback:
#
#   spore share  -> two spore serve nodes, each holding about half the pieces
#   spore fetch -print-topic -> mycelium signs one holder record per node,
#   announces each across three backends run by three operators, loses one
#   backend, looks the topic up and exports the verified records
#   spore fetch -holder-records (no -store, no -holders) -> byte-identical file
#
#   usage: tools/swarm-mycelium/wire.sh MYCELIUM_FABRIC_DIR [SIZE_BYTES]
#
# MYCELIUM_FABRIC_DIR is mycelium's substrates/relay-substrate-fabric-v0.4
# (needs python3 with cryptography and websockets). Exits non-zero on any
# mismatch. The backends are mycelium's in-process MemoryAdapters: records
# cross from Python to Go as the exported JSON file, the pieces cross real
# sockets.
set -euo pipefail
FABRIC="${1:?usage: wire.sh MYCELIUM_FABRIC_DIR [SIZE_BYTES]}"
SIZE="${2:-9000123}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/spore-wire.XXXXXX")"
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT

(cd "$REPO" && go build -o "$WORK/spore" ./cmd/spore)
S="$WORK/spore"
cd "$WORK"
head -c "$SIZE" /dev/urandom > payload.bin
"$S" share -store "disk://$WORK/holdA" -file payload.bin -ticket-out ticket -ttl 1h

mkdir holdB
n=0
for f in holdA/*.body; do
  n=$((n + 1))
  if [ $((n % 2)) = 0 ]; then b="${f%.body}"; mv "$b".* holdB/; fi
done

"$S" serve -dir "$WORK/holdA" -listen 127.0.0.1:0 > serveA.log 2>&1 & PIDS+=($!)
"$S" serve -dir "$WORK/holdB" -listen 127.0.0.1:0 > serveB.log 2>&1 & PIDS+=($!)
addr() { for _ in $(seq 50); do a="$(grep -o 'sporepeer://[0-9.:]*' "$1" | head -1 | sed 's#sporepeer://##')"; [ -n "$a" ] && { echo "$a"; return; }; sleep 0.1; done; echo "no address in $1" >&2; exit 1; }
A="$(addr serveA.log)"; B="$(addr serveB.log)"
echo "node A $A ($(ls holdA/*.body | wc -l) bodies), node B $B ($(ls holdB/*.body | wc -l) bodies)"

TOPIC="$("$S" fetch -ticket-file ticket -print-topic)"
PYTHONPATH="$FABRIC" python3 "$HERE/announce_lookup.py" "$TOPIC" "$WORK/records.json" "$A" "$B"

"$S" fetch -holder-records records.json -ticket-file ticket -out fetched.bin -parallel 4
cmp payload.bin fetched.bin
echo "WIRED: $(wc -c < fetched.bin) bytes byte-identical through mycelium holder records"
