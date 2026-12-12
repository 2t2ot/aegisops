#!/usr/bin/env bash
# Independent AegisOps vs Nuclei benchmark — LOCAL LOOPBACK LABS ONLY.
# Targets are intentionally-vulnerable apps we run ourselves on 127.0.0.1.
# Usage: bash run_benchmark.sh webgoat   (jar must exist in ../targets/)
set -u
cd "$(dirname "$0")/.."   # benchmarks/independent/
export PATH="$HOME/tools/bin:$PATH"
export TMPDIR="$HOME/workspace/tmp-bench"; mkdir -p "$TMPDIR" raw
export PYTHONPATH="$HOME/workspace/hackathons/agent-project"
TARGET="${1:-webgoat}"
stamp() { date -u +%FT%TZ; }

case "$TARGET" in
webgoat)
  PORT=8080; URL="http://127.0.0.1:$PORT/WebGoat/"
  JAVA="$HOME/tools/jdk-17.0.21.1+2-jre/bin/java"
  [ -x "$JAVA" ] || JAVA=java
  echo "[$(stamp)] starting WebGoat jar on $URL"
  (cd targets && "$JAVA" -Xmx512m -jar webgoat-2023.4.jar \
     --server.address=127.0.0.1 \
     > ../raw/webgoat-server.log 2>&1 & echo $! > ../raw/webgoat.pid)
  ;;
*) echo "unknown target $TARGET"; exit 2;;
esac

cleanup() { kill "$(cat raw/$TARGET.pid)" 2>/dev/null; }
trap cleanup EXIT

for i in $(seq 1 90); do
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$URL" || true)
  [ "$code" != "000" ] && { echo "[$(stamp)] up: HTTP $code after ${i}x2s"; break; }
  sleep 2
done
curl -s -o "raw/$TARGET-home.html" -w 'home HTTP %{http_code} %{size_download}B\n' "$URL"

echo "[$(stamp)] AegisOps deep (loopback lab)"
T0=$(date +%s)
AEGISOPS_ALLOW_LOOPBACK_LAB=1 AEGISOPS_OUT="$PWD/raw/$TARGET-aegisops.json" \
  timeout 900 python3 -m aegisops.agent "$URL" --deep --format json --seed 42 \
  --authz-file "$PWD/scripts/authz-loopback.json" \
  > "raw/$TARGET-aegisops.log" 2>&1
echo "aegisops exit=$? secs=$(( $(date +%s)-T0 ))" | tee "raw/$TARGET-aegisops.time"

echo "[$(stamp)] Nuclei (tags cve,misconfig,exposure,default-login; sev low+)"
T0=$(date +%s)
timeout 900 nuclei -u "$URL" -duc -ni \
  -tags cve,misconfig,exposure,default-login \
  -severity low,medium,high,critical \
  -timeout 5 -rate-limit 50 \
  -jsonl -o "raw/$TARGET-nuclei.jsonl" \
  > "raw/$TARGET-nuclei.log" 2>&1
echo "nuclei exit=$? secs=$(( $(date +%s)-T0 ))" | tee "raw/$TARGET-nuclei.time"
echo "[$(stamp)] done $TARGET"
