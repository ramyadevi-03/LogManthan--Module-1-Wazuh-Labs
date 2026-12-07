#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

require_docker
command -v openssl >/dev/null 2>&1 || { echo "OpenSSL is required for local secret generation." >&2; exit 1; }
umask 077

if [[ ! -f "$ENV_FILE" ]]; then
  : > "$ENV_FILE"
fi

for name in WAZUH_INDEXER_PASSWORD WAZUH_DASHBOARD_PASSWORD WAZUH_API_PASSWORD; do
  value="$(sed -n "s/^${name}=//p" "$ENV_FILE" | tail -n 1 | tr -d '\r')"
  if [[ -z "$value" ]]; then
    value="$(openssl rand -hex 32)"
    printf '%s=%s\n' "$name" "$value" >> "$ENV_FILE"
  fi
  [[ "$value" =~ ^[[:xdigit:]]{32,64}$ ]] || { echo "$name must be 32-64 hexadecimal characters." >&2; exit 1; }
  printf -v "$name" '%s' "$value"
done

[[ "$WAZUH_INDEXER_PASSWORD" != "$WAZUH_DASHBOARD_PASSWORD" &&
   "$WAZUH_INDEXER_PASSWORD" != "$WAZUH_API_PASSWORD" &&
   "$WAZUH_DASHBOARD_PASSWORD" != "$WAZUH_API_PASSWORD" ]] || {
  echo "Wazuh passwords must be distinct; replace the values in .env." >&2
  exit 1
}

CERT_DIR="$ROOT/infrastructure/wazuh-manager/config/wazuh_indexer_ssl_certs"
CERT_COMPOSE="$ROOT/infrastructure/wazuh-manager/generate-indexer-certs.yml"
required_certs=(root-ca.pem root-ca-manager.pem wazuh.manager.pem wazuh.manager-key.pem
  wazuh.indexer.pem wazuh.indexer-key.pem wazuh.dashboard.pem wazuh.dashboard-key.pem
  admin.pem admin-key.pem)
missing=0
for cert in "${required_certs[@]}"; do
  [[ -f "$CERT_DIR/$cert" ]] || missing=1
done
if (( missing )); then
  docker compose --env-file "$ENV_FILE" -f "$CERT_COMPOSE" run --rm generator
fi
for cert in "${required_certs[@]}"; do
  [[ -f "$CERT_DIR/$cert" ]] || { echo "Certificate generation did not create $cert." >&2; exit 1; }
done

indexer_hash="$(docker run --rm --env-file "$ENV_FILE" \
  --env OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk \
  --entrypoint bash wazuh/wazuh-indexer:4.14.11 -lc \
  '/usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$WAZUH_INDEXER_PASSWORD"')"
dashboard_hash="$(docker run --rm --env-file "$ENV_FILE" \
  --env OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk \
  --entrypoint bash wazuh/wazuh-indexer:4.14.11 -lc \
  '/usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$WAZUH_DASHBOARD_PASSWORD"')"
[[ -n "$indexer_hash" && -n "$dashboard_hash" ]] || { echo "Could not derive password hashes." >&2; exit 1; }

escape_sed() { printf '%s' "$1" | sed 's/[&|]/\\&/g'; }
sed "s|__GENERATE_ADMIN_HASH__|$(escape_sed "$indexer_hash")|g; s|__GENERATE_DASHBOARD_HASH__|$(escape_sed "$dashboard_hash")|g" \
  "$ROOT/infrastructure/wazuh-manager/config/wazuh_indexer/internal_users.yml" \
  > "$ROOT/infrastructure/wazuh-manager/config/wazuh_indexer/internal_users.runtime.yml"
sed "s|__WAZUH_API_PASSWORD__|$WAZUH_API_PASSWORD|g" \
  "$ROOT/infrastructure/wazuh-manager/config/wazuh_dashboard/wazuh.yml" \
  > "$ROOT/infrastructure/wazuh-manager/config/wazuh_dashboard/wazuh.runtime.yml"
chmod 600 "$ENV_FILE" \
  "$ROOT/infrastructure/wazuh-manager/config/wazuh_indexer/internal_users.runtime.yml" \
  "$ROOT/infrastructure/wazuh-manager/config/wazuh_dashboard/wazuh.runtime.yml"
echo "Secrets and certificates are ready; values were not printed."
