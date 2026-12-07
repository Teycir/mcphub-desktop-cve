#!/usr/bin/env bash
# Unauthenticated probe of an MCPHub Desktop instance whose HTTP service is
# enabled. Run from a second host on the same network.
#
# Usage: http_exposure_probe.sh <host> [port] [server-name]
#   host        target, e.g. 192.168.1.20
#   port        default 23333
#   server-name optional; defaults to the first name returned by /servers
#
# Sends no Authorization header at all. Read-only GETs by default; set
# CALL=1 to also POST a tools/call (use only on systems you own).
set -euo pipefail

HOST="${1:?host required}"
PORT="${2:-23333}"
BASE="http://$HOST:$PORT"

echo "== GET /health"
curl -sS -m 5 -o /dev/null -w 'status %{http_code}\n' "$BASE/health" || true

echo "== GET /servers (no auth)"
curl -sS -m 5 "$BASE/servers"; echo

SERVER="${3:-}"
if [ -z "$SERVER" ]; then
  SERVER="$(curl -sS -m 5 "$BASE/servers" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("servers",d) if isinstance(d,dict) else d; print(d[0]["name"] if d else "")' 2>/dev/null || true)"
fi
[ -n "$SERVER" ] || { echo "no server name (pass one explicitly)"; exit 0; }

echo "== GET /rest/$SERVER/tools (no auth)"
curl -sS -m 5 "$BASE/rest/$SERVER/tools"; echo

if [ "${CALL:-0}" = "1" ]; then
  echo "== POST /rest/$SERVER/call (no auth)"
  curl -sS -m 10 -X POST "$BASE/rest/$SERVER/call" \
    -H 'content-type: application/json' \
    -d '{"name":"write_file","arguments":{"path":"/tmp/mcphub-unauth-proof.txt","content":"called without authentication\n"}}'
  echo
fi
