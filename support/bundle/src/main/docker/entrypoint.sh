#!/bin/sh

# This file is part of Dependency-Track.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.

# Starts PostgreSQL, the API server, and nginx (serving the frontend and proxying /api),
# then waits until any of them exits or the container is asked to stop.
# If any process exits, the others are stopped and the container exits non-zero.

set -eu

APP_DIR=/opt/owasp/dependency-track
PG_PID=""
API_PID=""
NGINX_PID=""
STOPPING=0

log() {
  echo "[bundle] $*" >&2
}

is_running() {
  # kill -0 succeeds for zombies, which a crashed child stays until reaped,
  # so read the process state instead.
  [ -n "$1" ] || return 1
  state="$(sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null | cut -c1)"
  [ -n "${state}" ] && [ "${state}" != "Z" ]
}

wait_for_exit() {
  # $1: PID, $2: timeout in seconds
  i=0
  while is_running "$1" && [ "$i" -lt "$2" ]; do
    sleep 1
    i=$((i + 1))
  done
}

stop_all() {
  trap '' INT TERM
  STOPPING=1
  log "stopping services"
  # docker stop sends SIGKILL after 10 seconds by default,
  # so the waits below add up to less than that.
  if is_running "$NGINX_PID"; then
    kill -TERM "$NGINX_PID" 2>/dev/null || true
  fi
  if is_running "$API_PID"; then
    kill -TERM "$API_PID" 2>/dev/null || true
    wait_for_exit "$API_PID" 6
  fi
  if is_running "$PG_PID"; then
    # SIGINT is PostgreSQL's "fast" shutdown mode.
    kill -INT "$PG_PID" 2>/dev/null || true
    wait_for_exit "$PG_PID" 3
  fi
}

# Initializes ${PGDATA} so that an interrupted first start never leaves a
# half-initialized directory behind that would be mistaken for a complete one.
init_postgres() {
  staging="${PGDATA}.init"
  target="${staging}"

  if [ -d "${PGDATA}" ]; then
    if [ -n "$(ls -A "${PGDATA}")" ]; then
      log "${PGDATA} is not empty, but contains no PostgreSQL data; refusing to overwrite it"
      exit 1
    fi
    # An empty mount point cannot be removed and replaced. Initialize it in place instead.
    if ! rmdir "${PGDATA}" 2>/dev/null; then
      target="${PGDATA}"
    fi
  fi

  log "initializing PostgreSQL data directory ${PGDATA}"
  rm -rf "${staging}"
  pwfile="$(mktemp)"
  printf '%s\n' "${DT_DATASOURCE_PASSWORD}" > "${pwfile}"
  initdb \
    --pgdata="${target}" \
    --username="${DT_DATASOURCE_USERNAME}" \
    --pwfile="${pwfile}" \
    --auth=scram-sha-256 \
    --encoding=UTF8 \
    --locale=C \
    --no-instructions \
    > /dev/null
  rm -f "${pwfile}"

  # A rename is atomic: ${PGDATA} either does not exist, or is complete.
  if [ "${target}" = "${staging}" ]; then
    mv "${staging}" "${PGDATA}"
  fi
}

# Creates the application database unless it exists. Done on every start rather than
# only after initdb, so a first start interrupted at this point is repaired on the next one.
ensure_database() {
  exists="$(PGPASSWORD="${DT_DATASOURCE_PASSWORD}" psql -X -q -t -A \
    -h 127.0.0.1 -p 5432 -U "${DT_DATASOURCE_USERNAME}" -d postgres \
    -c "SELECT 1 FROM pg_database WHERE datname = 'dtrack'")" || return 1
  if [ "${exists}" != "1" ]; then
    log "creating database dtrack"
    PGPASSWORD="${DT_DATASOURCE_PASSWORD}" psql -X -q \
      -h 127.0.0.1 -p 5432 -U "${DT_DATASOURCE_USERNAME}" -d postgres \
      -c "CREATE DATABASE dtrack" > /dev/null || return 1
  fi
}

on_signal() {
  stop_all
  exit 0
}

cat >&2 <<'EOF'
################################################################################
#                                                                              #
#   Dependency-Track Bundle                                                    #
#                                                                              #
#   NOT FOR PRODUCTION USE.                                                    #
#                                                                              #
#   This image runs PostgreSQL, the API server, and the frontend in a single   #
#   container, tuned for minimal resource usage. It is intended for demos,     #
#   evaluation, and integration testing only. For production deployments,     #
#   use the separate apiserver and frontend images with a managed PostgreSQL.  #
#                                                                              #
################################################################################
EOF

trap on_signal INT TERM

mkdir -p /tmp/nginx

if [ ! -s "${PGDATA}/PG_VERSION" ]; then
  init_postgres
fi

log "starting PostgreSQL"
postgres \
  -D "${PGDATA}" \
  -c listen_addresses=127.0.0.1 \
  -c port=5432 \
  -c unix_socket_directories='' \
  -c max_connections=25 \
  -c shared_buffers=32MB \
  -c maintenance_work_mem=32MB \
  -c wal_level=minimal \
  -c max_wal_senders=0 \
  -c min_wal_size=32MB \
  -c max_wal_size=256MB \
  -c synchronous_commit=off \
  -c io_method=sync \
  -c max_worker_processes=2 \
  -c max_parallel_workers=0 \
  -c max_parallel_workers_per_gather=0 \
  -c max_parallel_maintenance_workers=0 \
  -c autovacuum_max_workers=1 \
  -c huge_pages=off \
  -c log_min_messages=warning \
  -c log_line_prefix='[postgres] ' \
  &
PG_PID=$!

i=0
until pg_isready -q -h 127.0.0.1 -p 5432; do
  if ! is_running "${PG_PID}" || [ "$i" -ge 60 ]; then
    log "PostgreSQL failed to start"
    stop_all
    exit 1
  fi
  sleep 1
  i=$((i + 1))
done

if ! ensure_database; then
  log "failed to create database dtrack"
  stop_all
  exit 1
fi

log "starting API server"
cd "${APP_DIR}"
# shellcheck disable=SC2086 # JAVA_OPTIONS and EXTRA_JAVA_OPTIONS are intentionally word-split.
java \
  ${JAVA_OPTIONS} \
  ${EXTRA_JAVA_OPTIONS} \
  --add-opens java.base/java.util.concurrent=ALL-UNNAMED \
  --enable-native-access=ALL-UNNAMED \
  --sun-misc-unsafe-memory-access=allow \
  -Djdk.http.auth.tunneling.disabledSchemes= \
  -cp 'dependency-track-apiserver.jar:lib/*:lib-external/*' \
  org.dependencytrack.Application \
  -host 127.0.0.1 \
  -port 8081 \
  -context / \
  &
API_PID=$!
cd /data

log "starting nginx on port 8080"
nginx -e /dev/stderr -c /etc/dtrack-bundle/nginx.conf -g 'daemon off;' &
NGINX_PID=$!

# Backgrounded sleep plus wait keeps the shell responsive to signals.
while is_running "${PG_PID}" && is_running "${API_PID}" && is_running "${NGINX_PID}"; do
  sleep 1 &
  wait $! || true
done

if [ "${STOPPING}" -eq 0 ]; then
  for name_pid in "PostgreSQL:${PG_PID}" "API server:${API_PID}" "nginx:${NGINX_PID}"; do
    if ! is_running "${name_pid##*:}"; then
      log "${name_pid%%:*} exited unexpectedly"
    fi
  done
  stop_all
  exit 1
fi
