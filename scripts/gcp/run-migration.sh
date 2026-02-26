#!/usr/bin/env bash

set -euo pipefail

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command not found: $1" >&2
    exit 1
  fi
}

require_env() {
  local key="$1"
  if [[ -z "${!key:-}" ]]; then
    echo "error: required env var not set: $key" >&2
    exit 1
  fi
}

PSQL_BIN="${PSQL_BIN:-}"
if [[ -z "${PSQL_BIN}" ]]; then
  if command -v psql >/dev/null 2>&1; then
    PSQL_BIN="$(command -v psql)"
  elif [[ -x "/opt/homebrew/opt/libpq/bin/psql" ]]; then
    PSQL_BIN="/opt/homebrew/opt/libpq/bin/psql"
  else
    echo "error: required command not found: psql" >&2
    exit 1
  fi
fi

require_env DB_NAME
require_env DB_USER
require_env DB_PASS

MIGRATION_FILE="${MIGRATION_FILE:-db/migrations/000001_init.sql}"
DB_HOST="${DB_HOST:-127.0.0.1}"
DB_PORT="${DB_PORT:-5432}"

if [[ ! -f "${MIGRATION_FILE}" ]]; then
  echo "error: migration file not found: ${MIGRATION_FILE}" >&2
  exit 1
fi

export PGPASSWORD="${DB_PASS}"

"${PSQL_BIN}" "host=${DB_HOST} port=${DB_PORT} dbname=${DB_NAME} user=${DB_USER} sslmode=disable" -f "${MIGRATION_FILE}"

echo "Migration applied: ${MIGRATION_FILE}"
