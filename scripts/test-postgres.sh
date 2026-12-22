#!/usr/bin/env bash
set -euo pipefail

candidate=${1:?pass a local app image}
export AUTH_PORTAL_IMAGE=$candidate
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export DATA_KEY="$(openssl rand -base64 32)" SESSION_SECRET="$(openssl rand -hex 32)"
export ADMIN_BOOTSTRAP_USERS=test SESSION_COOKIE_DOMAIN=localhost
project="pgtest$(openssl rand -hex 10)"
override=$(mktemp)
legacy=$(mktemp)
empty=$(mktemp)
cat > "$override" <<'EOF'
services:
  auth-portal:
    ports: !reset []
    healthcheck:
      interval: 2s
  postgres:
    healthcheck:
      interval: 2s
EOF
# Release fixtures intentionally stay pinned to the v2.0.7 stack.
previous=modomofn/auth-portal:v2.0.7@sha256:b0bad2ba451dca81c7c8340fa0f513829a28e46e60d2ee66a04a1d078246b538
old=postgres:15.19@sha256:7e2070cf6ad06fb3cbbd141b1bafbb7fd5bb63e2b6001e6daf34448eb555e4b3
printf 'services:\n  postgres:\n    image: %s\n' "$old" > "$legacy"
mode=()
compose() {
  docker compose --env-file "$empty" -p "$project" -f auth-portal-full-stack-dev_docker-compose.yml "${mode[@]}" -f "$override" "$@"
}
cleanup() {
  compose down -v --remove-orphans
  docker image rm "$project-postgres" >/dev/null 2>&1 || true
  rm -f "$override" "$empty" "$legacy"
}
trap cleanup EXIT
sql() {
  local query="$1" database="${2:-authportaldb}"
  compose exec -T postgres psql -XAt -v ON_ERROR_STOP=1 -U authportal -d "$database" -c "$query"
}
verify() {
  [[ $(sql "SELECT count(*) FROM users u, roles r, oauth_clients c, app_config a
    WHERE u.username='fixture' AND r.name='fixture' AND c.client_id='fixture'
    AND a.namespace='fixture'" "${1:-authportaldb}") == 1 ]]
}
start() {
  compose up --no-build --pull never -d --wait --wait-timeout 120
}
hardened() {
  start
  compose exec -T postgres sh -ec 'test "$(id -u)" = 999 && ! command -v gosu'
  [[ $(sql "SELECT rolpassword LIKE 'SCRAM-SHA-256%' FROM pg_authid WHERE rolname='authportal'") == t ]]
}
compose pull postgres
docker pull -q "$old"
docker pull -q "$previous"
mode=(-f "$legacy")
export AUTH_PORTAL_IMAGE=$previous
start
[[ $(sql 'SHOW server_version_num') == 150019 ]]
sql "INSERT INTO users(username) VALUES ('fixture'); INSERT INTO roles(name) VALUES ('fixture');
INSERT INTO oauth_clients(client_id,name) VALUES ('fixture','fixture');
INSERT INTO app_config(namespace,key,value) VALUES ('fixture','probe','true')"
before=$(compose ps -q postgres)
export AUTH_PORTAL_IMAGE=$candidate
compose up -d --no-deps --no-build --pull never --wait --wait-timeout 120 auth-portal
[[ $(compose ps -q postgres) == "$before" ]]
verify
echo 'App-only upgrade preserved the v2.0.7 database container'
compose down
mode=()
start
verify
compose exec -T postgres sh -c 'pg_dump -U authportal -Fc -f /tmp/probe.dump authportaldb'
sql 'CREATE DATABASE restored'
compose exec -T postgres sh -c 'pg_restore -U authportal -e -d restored /tmp/probe.dump'
verify restored
compose down
mode=(-f compose.postgres-hardened.yml)
compose build postgres
hardened
verify
compose stop auth-portal postgres
hardened
verify
compose down
mode=()
start
verify
compose down -v
mode=(-f compose.postgres-hardened.yml)
hardened
echo "Standard upgrade, restore, opt-in hardening, restart, rollback and fresh initialization passed"
