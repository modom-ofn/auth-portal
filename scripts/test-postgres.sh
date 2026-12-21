#!/usr/bin/env bash
set -euo pipefail

export AUTH_PORTAL_IMAGE=${1:?pass a local app image}
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export DATA_KEY="$(openssl rand -base64 32)" SESSION_SECRET="$(openssl rand -hex 32)"
export ADMIN_BOOTSTRAP_USERS=test SESSION_COOKIE_DOMAIN=localhost
project="pgtest$(openssl rand -hex 10)"
override=$(mktemp)
empty=$(mktemp)
cat > "$override" <<EOF
services:
  auth-portal:
    ports: !reset []
    healthcheck:
      interval: 2s
  postgres:
    image: $project-db
    healthcheck:
      interval: 2s
EOF
compose() {
  docker compose --env-file "$empty" -p "$project" -f auth-portal-full-stack-dev_docker-compose.yml -f "$override" "$@"
}
cleanup() {
  docker rm -fv "$project-old" >/dev/null 2>&1 || true
  compose down -v --remove-orphans
  docker image rm "$project-db" >/dev/null || true
  rm -f "$override" "$empty"
}
trap cleanup EXIT
compose build postgres
compose create --no-build postgres
volume=$(docker inspect "$(compose ps -aq postgres)" --format '{{(index .Mounts 0).Name}}')
[[ "$volume" == "${project}_pgdata" ]]
old=$(awk 'NR==1 {print $2}' postgres/Dockerfile)
legacy() {
  MSYS_NO_PATHCONV=1 docker run -d --name "$project-old" --network none -v "$volume:/var/lib/postgresql/data" \
    -e POSTGRES_PASSWORD -e POSTGRES_USER=authportal -e POSTGRES_DB=authportaldb "$old"
  for i in {1..60}; do
    if docker exec "$project-old" pg_isready -h 127.0.0.1 -U authportal -d authportaldb >/dev/null; then return; fi
    sleep 1
  done
  return 1
}
sql() {
  local query="$1" database="${2:-authportaldb}"
  compose exec -T postgres psql -XAt -v ON_ERROR_STOP=1 -U authportal -d "$database" -c "$query"
}
verify() {
  [[ $(sql "SELECT count(*) FROM users u, roles r, oauth_clients c, app_config a, upgrade_probe p
    WHERE u.username='fixture' AND r.name='fixture' AND c.client_id='fixture'
    AND a.namespace='fixture' AND p.id=189" "${1:-authportaldb}") == 1 ]]
}
start() {
  compose up --no-build --pull never -d --wait --wait-timeout 120
  compose exec -T postgres sh -ec 'test "$(id -u)" = 999 && ! command -v gosu'
  [[ $(sql "SELECT rolpassword LIKE 'SCRAM-SHA-256%' FROM pg_authid WHERE rolname='authportal'") == t ]]
}
legacy
docker exec "$project-old" psql -v ON_ERROR_STOP=1 -U authportal -d authportaldb -c 'CREATE TABLE upgrade_probe(id int); INSERT INTO upgrade_probe VALUES (189)'
docker stop "$project-old"
docker rm "$project-old"
start
sql "INSERT INTO users(username) VALUES ('fixture'); INSERT INTO roles(name) VALUES ('fixture');
INSERT INTO oauth_clients(client_id,name) VALUES ('fixture','fixture');
INSERT INTO app_config(namespace,key,value) VALUES ('fixture','probe','true')"
compose stop auth-portal postgres
start
verify
compose exec -T postgres sh -c 'pg_dump -U authportal -Fc -f /tmp/probe.dump authportaldb'
sql 'CREATE DATABASE restored'
compose exec -T postgres sh -c 'pg_restore -U authportal -e -d restored /tmp/probe.dump'
verify restored
compose stop auth-portal postgres
legacy
[[ $(docker exec "$project-old" psql -U authportal -d authportaldb -Atc "SELECT username FROM users WHERE username='fixture'") == fixture ]]
docker stop "$project-old"
docker rm "$project-old"
compose down -v
start
echo "Upgrade, restart, restore, rollback and fresh initialization passed"
