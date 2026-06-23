#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

mapfile -t CANDIDATES < <(
  ps -eo pid=,args= | awk '/[p]ython([0-9.]*)? .*app\.py/ { print $1 }'
)

PIDS=()
for pid in "${CANDIDATES[@]}"; do
  if [ -d "/proc/$pid" ] && [ "$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)" = "$DIR" ]; then
    PIDS+=("$pid")
  fi
done

if [ "${#PIDS[@]}" -eq 0 ]; then
  echo "Kein DOKTRIN-AI-Server aus $DIR gefunden."
  exit 0
fi

echo "Stoppe DOKTRIN-AI: ${PIDS[*]}"
kill "${PIDS[@]}"
echo "DOKTRIN-AI gestoppt."
