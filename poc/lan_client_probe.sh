#!/bin/sh
# Independent LAN client probe for MC-2026-02. Run this from a DIFFERENT physical
# machine on the same network as the MCPHub Desktop host, not on the host itself.
#
#   ./lan_client_probe.sh 192.168.1.100 [port]
#   SERVER=poc-fs ./lan_client_probe.sh 192.168.1.100
#
# It sends no Authorization header. It invokes the configured write_file tool, which
# writes a harmless file on the SERVER host. Check that file and the server's
# activity_log afterwards (both commands are printed at the end).
set -eu
HOST=${1:?usage: $0 HOST [PORT]}
PORT=${2:-23333}
BASE="http://$HOST:$PORT"
SERVER=${SERVER:-poc-fs}
BODY='{"tool":"write_file","arguments":{"path":"/tmp/mcphub-lan-proof.txt","content":"written from an independent LAN host via unauthenticated HTTP\n"}}'

echo "client host : $(hostname)"
echo "client addr : $(hostname -I 2>/dev/null || hostname -i)"
echo "time (UTC)  : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "target      : $BASE"
echo

echo "== GET /health"
curl -sS -m 8 -w '\nstatus %{http_code}\n' "$BASE/health"
echo "== GET /servers"
curl -sS -m 8 "$BASE/servers"; echo
echo "== GET /rest/$SERVER/tools"
curl -sS -m 8 "$BASE/rest/$SERVER/tools"; echo
echo "== POST /rest/$SERVER/call"
curl -sS -m 10 -X POST "$BASE/rest/$SERVER/call" \
  -H 'content-type: application/json' -d "$BODY"; echo
echo "== POST /mcp initialize"
curl -sS -m 8 -X POST "$BASE/mcp" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"lan-probe","version":"0"}}}'
echo

echo "Capture on the SERVER host:"
echo '  cat /tmp/mcphub-lan-proof.txt && sha256sum /tmp/mcphub-lan-proof.txt'
echo '  sqlite3 "$APPDATA/app.mcphub.desktop/mcphub.db" \'
echo '    "select created_at,server,tool,status,key_name,source_ip from activity_log order by rowid desc limit 1;"'
