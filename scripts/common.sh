#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="$ROOT/infrastructure/docker-compose.yml"
ENV_FILE="$ROOT/.env"
export LABS_UID="${LABS_UID:-$(id -u)}"
export LABS_GID="${LABS_GID:-$(id -g)}"

require_docker() {
  command -v docker >/dev/null 2>&1 || { echo "Docker CLI is required." >&2; return 1; }
  docker info >/dev/null 2>&1 || { echo "Docker Engine is unavailable." >&2; return 1; }
}

require_env() {
  [[ -f "$ENV_FILE" ]] || { echo "Missing .env; run scripts/setup.sh first." >&2; return 1; }
}

compose() {
  require_env
  docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" "$@"
}

compose_all_profiles() {
  require_env
  docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" --profile lab06 --profile tools "$@"
}
