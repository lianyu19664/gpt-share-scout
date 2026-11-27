#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ -f "$ROOT/.local/env.sh" ]]; then . "$ROOT/.local/env.sh"; fi
export PATH="$ROOT/.local/bin:$PATH"

BIN="$ROOT/harvester-linux-amd64"
RUN_ID="local-$(date +%s)"
TMP_ROOT="$(mktemp -d)"
HTTP_PID=""
DNS_PID=""
cleanup() {
  if [[ -n "$HTTP_PID" ]]; then kill "$HTTP_PID" 2>/dev/null || true; fi
  if [[ -n "$DNS_PID" ]]; then kill "$DNS_PID" 2>/dev/null || true; fi
  rm -rf "$TMP_ROOT"
  rm -f "$BIN" zones.parquet harvest_"$RUN_ID".jsonl.zst shard_*.jsonl.zst shards_matrix_"$RUN_ID"*.json
}
trap cleanup EXIT

make verify
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w' -o "$BIN" ./cmd/harvester

if command -v file >/dev/null 2>&1; then
  file "$BIN"
  file "$BIN" | grep -Eq 'ELF 64-bit.*statically linked' || {
    echo 'release binary is not static' >&2
    exit 1
  }
fi
if command -v ldd >/dev/null 2>&1 && ldd "$BIN" 2>&1 | grep -qv 'not a dynamic executable'; then
  echo 'release binary has dynamic dependencies' >&2
  ldd "$BIN" >&2
  exit 1
fi

"$BIN" prepare-zones --help >/dev/null
"$BIN" scan-shard --help >/dev/null
"$BIN" finalize --help >/dev/null

TOKEN_FILE=""
for candidate in "$ROOT/czds.token" "$ROOT/czds.tonke"; do
  if [[ -f "$candidate" ]]; then
    TOKEN_FILE="${candidate#$ROOT/}"
    break
  fi
done
if [[ -n "$TOKEN_FILE" ]]; then
  "$BIN" prepare-zones \
    --run-id "$RUN_ID-live" \
    --out-parquet "$TMP_ROOT/live-zones.parquet" \
    --github-output "$TMP_ROOT/live-github-output" \
    --czds-token-file "$TOKEN_FILE" \
    --max-zones 1 \
    --max-lines-per-zone 1000
  if [[ -f "$ROOT/.local/env.sh" ]]; then . "$ROOT/.local/env.sh"; fi
  env -u CODEX_CI -u CODEX_THREAD_ID -u CODEX_AGENT duckdb -c "SELECT count(*) FROM read_parquet('$TMP_ROOT/live-zones.parquet');"
else
  echo 'czds.token not present, skipping bounded live CZDS check'
fi

# Serve deterministic zone and CT fixtures over HTTP. The binary exercises its
# real HTTP clients and the same command contracts used by the GitHub workflow.
mkdir -p "$TMP_ROOT/webroot/testdata/ct_tiles"
ln -s "$ROOT/testdata/sample.zone.gz" "$TMP_ROOT/webroot/testdata/sample.zone.gz"
cp -R "$ROOT/testdata/ct_tiles/tile" "$TMP_ROOT/webroot/testdata/ct_tiles/"
cp "$ROOT/testdata/ct_tiles/checkpoint" "$TMP_ROOT/webroot/testdata/ct_tiles/checkpoint"
cp "$ROOT/testdata/ct_tiles/log_list.json" "$TMP_ROOT/webroot/testdata/ct_tiles/log_list.json"
cat >"$TMP_ROOT/http_server.go" <<'EOF'
package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: http_server <root>")
		os.Exit(2)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	server := &http.Server{
		Handler:           http.FileServer(http.Dir(os.Args[1])),
		ReadHeaderTimeout: 5 * time.Second,
	}
	fmt.Println(listener.Addr().(*net.TCPAddr).Port)
	if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
		panic(err)
	}
}
EOF
go run "$TMP_ROOT/http_server.go" "$TMP_ROOT/webroot" >"$TMP_ROOT/http-port" 2>"$TMP_ROOT/http-log" &
HTTP_PID=$!
for _ in $(seq 1 50); do [[ -s "$TMP_ROOT/http-port" ]] && break; sleep 0.1; done
HTTP_PORT="$(cat "$TMP_ROOT/http-port")"
python3 - "$TMP_ROOT/webroot/testdata/ct_tiles/log_list.json" "$HTTP_PORT" <<'PYLOG'
import json
import sys
path, port = sys.argv[1:]
with open(path, encoding="utf-8") as handle:
    payload = json.load(handle)
for operator in payload.get("operators", []):
    for tile in operator.get("tiled_logs", []):
        if tile.get("monitoring_url"):
            tile["monitoring_url"] = f"http://127.0.0.1:{port}/testdata/ct_tiles/"
    for log in operator.get("logs", []):
        if log.get("monitoring_url"):
            log["monitoring_url"] = f"http://127.0.0.1:{port}/testdata/ct_tiles/"
        for tile in log.get("tiled_logs", []):
            if tile.get("monitoring_url"):
                tile["monitoring_url"] = f"http://127.0.0.1:{port}/testdata/ct_tiles/"
with open(path, "w", encoding="utf-8") as handle:
    json.dump(payload, handle)
    handle.write("\n")
PYLOG

GITHUB_OUTPUT="$TMP_ROOT/github-output"
"$BIN" prepare-zones \
  --run-id "$RUN_ID" \
  --out-parquet "$TMP_ROOT/zones.parquet" \
  --github-output "$GITHUB_OUTPUT" \
  --zone-urls "http://127.0.0.1:$HTTP_PORT/testdata/sample.zone.gz" \
  --log-list-url "http://127.0.0.1:$HTTP_PORT/testdata/ct_tiles/log_list.json" \
  --max-zones 1 \
  --max-lines-per-zone 1000

[[ -s "$TMP_ROOT/zones.parquet" ]]
grep -E '^shards=' "$GITHUB_OUTPUT" >/dev/null
SHARDS="$(sed -n 's/^shards=//p' "$GITHUB_OUTPUT" | tail -n1)"
[[ -n "$SHARDS" ]]

cat >"$TMP_ROOT/dns_server.go" <<'EOF'
package main

import (
	"fmt"
	"net"
	"os"

	"github.com/miekg/dns"
)

func main() {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
			name := r.Question[0].Name
			if name == "dead-apex.com." {
				response.Rcode = dns.RcodeNameError
			} else {
				address := "93.184.216.34"
				if name == "private-ip.com." {
					address = "10.0.0.1"
				}
				if name == "cgnat-ip.com." {
					address = "100.64.0.1"
				}
				rr, err := dns.NewRR(name + " 60 IN A " + address)
				if err != nil {
					panic(err)
				}
				response.Answer = []dns.RR{rr}
			}
		}
		if err := w.WriteMsg(response); err != nil {
			panic(err)
		}
	})
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		panic(err)
	}
	server := &dns.Server{PacketConn: conn, Handler: mux}
	fmt.Fprintln(os.Stdout, conn.LocalAddr().String())
	if err := server.ActivateAndServe(); err != nil {
		panic(err)
	}
}
EOF
go run "$TMP_ROOT/dns_server.go" >"$TMP_ROOT/dns-port" 2>"$TMP_ROOT/dns-log" &
DNS_PID=$!
for _ in $(seq 1 100); do [[ -s "$TMP_ROOT/dns-port" ]] && break; sleep 0.1; done
DNS_ADDR="$(head -n1 "$TMP_ROOT/dns-port")"
[[ -n "$DNS_ADDR" ]]

python3 - "$SHARDS" "$BIN" "$TMP_ROOT/zones.parquet" "$TMP_ROOT" "$RUN_ID" <<'PY'
import json
import os
import subprocess
import sys

shards = json.loads(sys.argv[1])
bin_path, zones, out_dir, run_id = sys.argv[2:]
for shard in shards:
    name = shard.get("name", "shard")
    log_url = shard.get("monitoring_url", "")
    out = os.path.join(out_dir, f"shard_{name}.jsonl.zst")
    subprocess.run([
        bin_path, "scan-shard", "--run-id", run_id, "--shard-name", name,
        "--log-url", log_url, "--zones-parquet", zones, "--out", out,
    ], check=True)
PY

env -u CODEX_CI -u CODEX_THREAD_ID -u CODEX_AGENT duckdb -csv -noheader -c "SELECT apex FROM read_parquet('$TMP_ROOT/zones.parquet') ORDER BY apex" >"$TMP_ROOT/zone-apexes"
grep -Fx 'active-target.com' "$TMP_ROOT/zone-apexes" >/dev/null
if grep -E 'parked-|xn--' "$TMP_ROOT/zone-apexes" >/dev/null; then
  echo 'zone parquet exclusions failed' >&2
  exit 1
fi
env -u CODEX_CI -u CODEX_THREAD_ID -u CODEX_AGENT duckdb -csv -noheader -c "SELECT hostname FROM read_json_auto('$TMP_ROOT/shard_*.jsonl.zst', union_by_name=true) ORDER BY hostname" >"$TMP_ROOT/shard-hostnames"
grep -Fx 'active-target.com' "$TMP_ROOT/shard-hostnames" >/dev/null
grep -Fx 'wildcard.example.com' "$TMP_ROOT/shard-hostnames" >/dev/null
if grep -E 'expired\.|precert\.|poison\.|sedoparking\.|foo\.dan\.com|foo\.bodis\.com|cloud\.amazonaws\.|xn--' "$TMP_ROOT/shard-hostnames" >/dev/null; then
  echo 'shard exclusions failed' >&2
  exit 1
fi
SHARD_SAAS_COUNT="$(env -u CODEX_CI -u CODEX_THREAD_ID -u CODEX_AGENT duckdb -csv -noheader -c "SELECT count(DISTINCT hostname) FROM read_json_auto('$TMP_ROOT/shard_*.jsonl.zst', union_by_name=true) WHERE hostname LIKE 'tenant%.saas-platform.io'")"
[[ "$SHARD_SAAS_COUNT" == "20" ]]

"$BIN" finalize \
  --run-id "$RUN_ID" \
  --shards-dir "$TMP_ROOT" \
  --out "$TMP_ROOT/harvest_${RUN_ID}.jsonl.zst" \
  --dns-servers "$DNS_ADDR"

[[ -s "$TMP_ROOT/harvest_${RUN_ID}.jsonl.zst" ]]
FINAL="$TMP_ROOT/harvest_${RUN_ID}.jsonl.zst"
env -u CODEX_CI -u CODEX_THREAD_ID -u CODEX_AGENT duckdb -csv -noheader -c "SELECT hostname FROM read_json_auto('$FINAL') ORDER BY hostname" >"$TMP_ROOT/final-hostnames"
grep -Fx 'active-target.com' "$TMP_ROOT/final-hostnames" >/dev/null
grep -Fx 'wildcard.example.com' "$TMP_ROOT/final-hostnames" >/dev/null
SAAS_COUNT="$(env -u CODEX_CI -u CODEX_THREAD_ID -u CODEX_AGENT duckdb -csv -noheader -c "SELECT count(*) FROM read_json_auto('$FINAL') WHERE hostname LIKE 'tenant%.saas-platform.io'")"
[[ "$SAAS_COUNT" == "20" ]]
if grep -E 'expired\\.|precert\\.|poison\\.|sedoparking\\.|foo\\.dan\\.com|foo\\.bodis\\.com|cloud\\.amazonaws\\.|xn--|dead-apex|private-ip|cgnat-ip' "$TMP_ROOT/final-hostnames" >/dev/null; then
  grep -E 'expired\\.|precert\\.|poison\\.|sedoparking\\.|foo\\.dan\\.com|foo\\.bodis\\.com|cloud\\.amazonaws\\.|xn--|dead-apex|private-ip|cgnat-ip' "$TMP_ROOT/final-hostnames" >&2 || true
  echo 'offline fixture exclusions failed' >&2
  exit 1
fi
echo 'local end-to-end workflow passed'
