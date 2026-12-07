#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_docker
require_env
compose_all_profiles ps
indexer_status="$(curl -k -sS -o /dev/null -w '%{http_code}' --max-time 10 https://127.0.0.1:9200/)" || {
  echo "Indexer endpoint is not responding on loopback port 9200." >&2
  exit 1
}
case "$indexer_status" in
  200|401) ;;
  *) echo "Unexpected Indexer HTTP status: $indexer_status" >&2; exit 1 ;;
esac
dashboard_status="$(curl -k -sS -o /dev/null -w '%{http_code}' --max-time 10 https://127.0.0.1:9443/api/status)" || {
  echo "Dashboard endpoint is not responding on loopback port 9443." >&2
  exit 1
}
case "$dashboard_status" in
  200|301|302|401) ;;
  *) echo "Unexpected Dashboard HTTP status: $dashboard_status" >&2; exit 1 ;;
esac
echo "Indexer and Dashboard endpoints responded; use Compose health status above for service readiness."
