#!/usr/bin/env bash
# Veydris Self-Sovereign Keep-Alive Heartbeat
# Zero external websites, zero SaaS tracking, zero third-party data sharing.
# Usage:
#   bash scripts/keepalive-local.sh          # Single execution (ideal for user crontab: */10 * * * *)
#   bash scripts/keepalive-local.sh --loop   # Continuous local background daemon (every 8 mins)

set -euo pipefail

TARGET_URL="${RENDER_APP_URL:-}"
LOOP_MODE=false

for arg in "$@"; do
  if [[ "$arg" == "--loop" ]]; then
    LOOP_MODE=true
  elif [[ -z "$TARGET_URL" ]]; then
    TARGET_URL="$arg"
  fi
done

TARGET_URL="${TARGET_URL:-https://veydris.onrender.com}"
TARGET_URL="${TARGET_URL%/}"

ping_endpoint() {
  local timestamp
  timestamp=$(date -u +"%Y-%m-%d %H:%M:%SZ")
  local start_ns
  start_ns=$(date +%s%N 2>/dev/null || date +%s)
  
  local http_code
  http_code=$(curl -s -L -o /dev/null -w "%{http_code}" --max-time 45 \
    -H "User-Agent: Veydris-Local-Sovereign-Keepalive/1.0" \
    "${TARGET_URL}/api/health" || true)
  http_code="${http_code:-000}"
  
  local end_ns
  end_ns=$(date +%s%N 2>/dev/null || date +%s)
  local latency_ms=0
  if [[ "$end_ns" =~ ^[0-9]+$ ]] && [[ "$start_ns" =~ ^[0-9]+$ ]] && [ "$end_ns" -ge "$start_ns" ]; then
    latency_ms=$(( (end_ns - start_ns) / 1000000 ))
  fi

  if [ "$http_code" -ge 200 ] && [ "$http_code" -lt 400 ]; then
    echo "[$timestamp] [SUCCESS] Target: ${TARGET_URL}/api/health | HTTP $http_code | Latency: ${latency_ms}ms"
  else
    echo "[$timestamp] [ALERT] Target: ${TARGET_URL}/api/health returned HTTP $http_code. Instance may be cold starting."
  fi
}

echo "=========================================================="
echo " Veydris Self-Sovereign Keep-Alive Heartbeat"
echo " Target: ${TARGET_URL}"
echo " Mode: $([ "$LOOP_MODE" = true ] && echo "Continuous Loop (8m interval)" || echo "Single Execution")"
echo "=========================================================="

if [ "$LOOP_MODE" = true ]; then
  echo "Running continuous heartbeat daemon. Press [Ctrl+C] to stop."
  while true; do
    ping_endpoint
    sleep 480
  done
else
  ping_endpoint
fi
