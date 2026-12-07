#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_docker
require_env

if [[ $# != 2 || "$2" != "--confirm" ]]; then
  echo "Usage: $0 lab02|lab03|lab04|lab05|lab06 --confirm" >&2
  exit 2
fi
lab="$1"
agent=""
case "$lab" in
  lab02|lab03) service="wazuh.agent" ;;
  lab04|lab05) service="wazuh.agent" ;;
  lab06) service="lab06-vulnerable-endpoint" ;;
  *)
    echo "Lab 1 has no mutable shared state; unsupported reset target: $lab" >&2
    exit 2
    ;;
esac
if [[ "$lab" == "lab06" ]]; then
  agent="$(compose --profile lab06 ps -q "$service")"
else
  agent="$(compose ps -q "$service")"
fi
[[ -n "$agent" ]] || { echo "The reference agent for $lab is not running." >&2; exit 1; }

case "$lab" in
  lab02|lab03)
    docker exec "$agent" sh -c 'd="$1"; mkdir -p "$d"; if [ -f "$d/events.log" ]; then mv "$d/events.log" "$d/events-archive-$(date -u +%Y%m%dT%H%M%SZ).log"; fi; : > "$d/events.log"' sh "/var/log/lab/$lab"
    ;;
  lab04)
    docker exec "$agent" python3 /lab04-file-ops.py --operation reset
    ;;
  lab05)
    docker exec "$agent" python3 /lab05-ops.py --operation initial
    compose restart "$service"
    ;;
  lab06)
    docker exec "$agent" python3 /lab06-ops.py --operation vulnerable
    compose --profile lab06 restart "$service"
    ;;
esac
echo "$lab reset completed. Historical alerts and Docker volumes were retained."
