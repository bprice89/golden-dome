#!/usr/bin/env bash
# Refresh the vendored ET Open web rules (run by hand on the host; provisioning never downloads).
set -euo pipefail
URL=https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz
FILES="emerging-web_server emerging-web_specific_apps emerging-sql emerging-exploit emerging-attack_response emerging-scan emerging-user_agents"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
curl -fsSL -o "$TMP/et.tgz" "$URL"
tar -xzf "$TMP/et.tgz" -C "$TMP"
mkdir -p "$HERE/et"
for f in $FILES; do cp "$TMP/rules/$f.rules" "$HERE/et/"; done
cp "$TMP/rules/LICENSE" "$TMP/rules/BSD-License.txt" "$HERE/et/"  # ET Open license travels with the rules
{ echo "url $URL"; echo "sha256 $(shasum -a 256 "$TMP/et.tgz" | cut -d' ' -f1)"; echo "fetched $(date -u +%Y-%m-%dT%H:%M:%SZ)"; } > "$HERE/et/SOURCE"
echo "fetched $(echo $FILES | wc -w) files into $HERE/et"
