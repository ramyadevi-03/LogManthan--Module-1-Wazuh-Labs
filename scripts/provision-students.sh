#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_docker
require_env
mkdir -p "$ROOT/datasets/cohorts" "$ROOT/answer_key_generator/keys/cohorts"
compose --profile tools run --rm --build lab-provisioner \
  --output-root /student-data \
  --key-root /instructor-keys \
  "$@"
