#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

"$SCRIPT_DIR/setup.sh"
if [[ "${ENABLE_LAB06:-0}" == "1" ]]; then
  compose --profile lab06 up -d
else
  compose up -d
fi
echo "Wazuh stack started. Dashboard: https://127.0.0.1:9443"
