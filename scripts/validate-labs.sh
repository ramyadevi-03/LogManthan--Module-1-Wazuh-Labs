#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_docker
require_env
compose config --quiet
compose --profile tools build lab-provisioner
compose --profile tools run --rm lab-validator
compose_all_profiles ps
