#!/usr/bin/env bash
# Runs in the VM as root: `make wazuh-up` pipes the repo .env on stdin.
# Renders runtime config under /opt/gd/wazuh, starts Wazuh, applies the archives ISM policy.
set -euo pipefail
. /mnt/lab/versions.env
D=/opt/gd/wazuh
COMPOSE="docker compose -p gdwazuh --env-file /mnt/lab/versions.env --env-file $D/.env -f /mnt/lab/wazuh/docker-compose.yml"

for n in gd-internal; do
  docker network inspect "$n" >/dev/null 2>&1 || { echo "lab is not up (no $n network): run 'make lab-up' first" >&2; exit 1; }
done

umask 077
install -d -m 0755 "$D" "$D/config"
cat > "$D/.env.new"
for k in WAZUH_INDEXER_USER WAZUH_INDEXER_PASSWORD WAZUH_API_USER WAZUH_API_PASSWORD WAZUH_DASHBOARD_PASSWORD GD_READER_PASSWORD; do
  grep -q "^$k=." "$D/.env.new" || { echo "missing $k in .env" >&2; rm -f "$D/.env.new"; exit 1; }
done
mv "$D/.env.new" "$D/.env"
get() { grep "^$1=" "$D/.env" | head -1 | cut -d= -f2-; }

bash /mnt/lab/wazuh/gen-certs.sh

# Indexer users: bcrypt hashes of the .env passwords. Re-hash only when they change.
stamp="$({ cat /mnt/lab/wazuh/config/internal_users.yml.tmpl; get WAZUH_INDEXER_PASSWORD; get WAZUH_DASHBOARD_PASSWORD; } | sha256sum | cut -d' ' -f1)"
if [ "$(cat $D/config/.pwstamp 2>/dev/null)" != "$stamp" ]; then
  hash() {
    docker run --rm --entrypoint bash "$WAZUH_INDEXER_IMAGE" -c \
      'JAVA_HOME=/usr/share/wazuh-indexer/jdk bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$1"' _ "$1" | tail -1
  }
  python3 - /mnt/lab/wazuh/config/internal_users.yml.tmpl "$D/config/internal_users.yml" \
      "$(hash "$(get WAZUH_INDEXER_PASSWORD)")" "$(hash "$(get WAZUH_DASHBOARD_PASSWORD)")" <<'PY'
import re, sys
src, dst, admin, kibana = sys.argv[1:]
t = open(src).read()
for user, h in (("admin", admin), ("kibanaserver", kibana)):
    t, n = re.subn(rf'(^{user}:\n  hash: )"[^"]*"', lambda m: m.group(1) + '"' + h + '"', t, flags=re.M)
    assert n == 1, user
open(dst, "w").write(t)
PY
  printf '%s' "$stamp" > "$D/config/.pwstamp"
fi
chown 1000:1000 "$D/config/internal_users.yml"
sed -e "s|@API_USER@|$(get WAZUH_API_USER)|" -e "s|@API_PASSWORD@|$(get WAZUH_API_PASSWORD)|" \
  /mnt/lab/wazuh/config/wazuh.yml.tmpl > "$D/config/wazuh.yml"
chown 1000:1000 "$D/config/wazuh.yml"

# Fresh install = no manager container yet; its first start already reads the current config.
docker inspect gd-wazuh-manager >/dev/null 2>&1 && had_manager=1 || had_manager=0
$COMPOSE up -d
new_manager=$((1 - had_manager))

# The manager only reads its bind-mounted config at container creation, so recreate it when
# those inputs change. Hash order: enable-archives.sh, gd_*.xml (sorted), wazuh_manager.conf.
C=/mnt/lab/wazuh/config
mstamp="$(cat $C/enable-archives.sh $(ls $C/gd_*.xml | LC_ALL=C sort) $C/wazuh_manager.conf | sha256sum | cut -d' ' -f1)"
if [ "$(cat $D/config/.managerstamp 2>/dev/null)" != "$mstamp" ]; then
  if [ "$had_manager" = 1 ]; then
    echo "manager config changed: recreating wazuh.manager"
    $COMPOSE up -d --force-recreate --no-deps wazuh.manager
    new_manager=1
  fi
  printf '%s' "$mstamp" > "$D/config/.managerstamp"
fi
# A new or recreated manager needs time before the API answers (bounded, 5 min).
if [ "$new_manager" = 1 ]; then
  AUTH="$(get WAZUH_API_USER):$(get WAZUH_API_PASSWORD)"
  ok=0
  for i in $(seq 1 60); do
    tok="$(curl -sk -m 5 -u "$AUTH" -X POST "https://127.0.0.1:55000/security/user/authenticate?raw=true" 2>/dev/null || true)"
    if [ -n "$tok" ] && curl -sk -m 5 -H "Authorization: Bearer $tok" https://127.0.0.1:55000/ 2>/dev/null | grep -q api_version; then ok=1; break; fi
    sleep 5
  done
  [ "$ok" = 1 ] || { echo "wazuh manager API not ready after 5 min" >&2; exit 1; }
fi

# Wait (bounded, 10 min) for the indexer, then apply the 7-day archives policy.
IDX_AUTH="$(get WAZUH_INDEXER_USER):$(get WAZUH_INDEXER_PASSWORD)"
for i in $(seq 1 60); do
  st="$(curl -sk -u "$IDX_AUTH" https://127.0.0.1:9200/_cluster/health 2>/dev/null | python3 -c 'import sys,json;print(json.load(sys.stdin)["status"])' 2>/dev/null || true)"
  [ "$st" = green ] || [ "$st" = yellow ] && break
  sleep 10
done
[ "$st" = green ] || [ "$st" = yellow ] || { echo "indexer not healthy after 10 min" >&2; exit 1; }

P=https://127.0.0.1:9200/_plugins/_ism/policies/gd-archives-7d
cur="$(curl -sk -u "$IDX_AUTH" "$P")"
q="$(printf '%s' "$cur" | python3 -c 'import sys,json;d=json.load(sys.stdin);print("?if_seq_no=%d&if_primary_term=%d"%(d["_seq_no"],d["_primary_term"]) if "_seq_no" in d else "")')"
curl -sk -u "$IDX_AUTH" -X PUT -H 'Content-Type: application/json' --fail-with-body \
  --data-binary @/mnt/lab/wazuh/ism-archives-retention.json "$P$q" >/dev/null
# Attach to any archives index that predates the policy (no-op when none exist).
curl -sk -u "$IDX_AUTH" -X POST -H 'Content-Type: application/json' \
  -d '{"policy_id":"gd-archives-7d"}' "https://127.0.0.1:9200/_plugins/_ism/add/wazuh-archives-*" >/dev/null || true
# Read-only indexer user for the Golden Dome connector (alerts + archives, read only). Idempotent.
SEC=https://127.0.0.1:9200/_plugins/_security/api
put() { curl -sk -u "$IDX_AUTH" -X PUT -H 'Content-Type: application/json' --fail-with-body --data-binary "$2" "$SEC/$1" >/dev/null; }
put roles/gd_reader @/mnt/lab/wazuh/config/gd_reader_role.json
# Password goes over stdin (@-), never argv.
get GD_READER_PASSWORD | python3 -c 'import sys,json;print(json.dumps({"password":sys.stdin.read().strip(),"description":"Golden Dome connector (read only)"}))' \
  | put internalusers/gd_reader @-
put rolesmapping/gd_reader '{"users":["gd_reader"]}'
echo "wazuh up: dashboard https://127.0.0.1:8443, indexer :9200, API :55000"
