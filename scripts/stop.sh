#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_docker
require_env
compose_all_profiles stop
echo "Containers stopped; persistent volumes and records were retained."
