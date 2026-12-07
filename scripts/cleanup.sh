#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_docker
require_env

if [[ "${CONFIRM_CLEANUP:-}" != "DELETE_WAZUH_LAB_VOLUMES" ]]; then
  echo "This removes the Compose project's named volumes and persistent Wazuh data." >&2
  echo "To proceed, set CONFIRM_CLEANUP=DELETE_WAZUH_LAB_VOLUMES explicitly." >&2
  exit 2
fi
compose_all_profiles down --volumes --remove-orphans
echo "The project's containers and named volumes were removed."
