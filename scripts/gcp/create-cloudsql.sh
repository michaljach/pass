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

require_cmd gcloud

require_env PROJECT_ID
require_env REGION
require_env INSTANCE_NAME
require_env DB_NAME
require_env DB_USER
require_env DB_PASS

DB_VERSION="${DB_VERSION:-POSTGRES_16}"
EDITION="${EDITION:-ENTERPRISE}"
CPU="${CPU:-2}"
MEMORY="${MEMORY:-4GB}"
DISK_SIZE_GB="${DISK_SIZE_GB:-20}"
BACKUP_START_TIME="${BACKUP_START_TIME:-03:00}"

echo "Using project: ${PROJECT_ID}"
gcloud config set project "${PROJECT_ID}" >/dev/null

echo "Enabling required APIs"
gcloud services enable \
  sqladmin.googleapis.com \
  compute.googleapis.com \
  servicenetworking.googleapis.com

if gcloud sql instances describe "${INSTANCE_NAME}" >/dev/null 2>&1; then
  echo "Cloud SQL instance already exists: ${INSTANCE_NAME}"
else
  echo "Creating Cloud SQL instance: ${INSTANCE_NAME}"
  gcloud sql instances create "${INSTANCE_NAME}" \
    --database-version="${DB_VERSION}" \
    --edition="${EDITION}" \
    --cpu="${CPU}" \
    --memory="${MEMORY}" \
    --region="${REGION}" \
    --storage-type=SSD \
    --storage-size="${DISK_SIZE_GB}" \
    --backup-start-time="${BACKUP_START_TIME}"
fi

if gcloud sql databases describe "${DB_NAME}" --instance="${INSTANCE_NAME}" >/dev/null 2>&1; then
  echo "Database already exists: ${DB_NAME}"
else
  echo "Creating database: ${DB_NAME}"
  gcloud sql databases create "${DB_NAME}" --instance="${INSTANCE_NAME}"
fi

if gcloud sql users list --instance="${INSTANCE_NAME}" --format="value(name)" | grep -qx "${DB_USER}"; then
  echo "User already exists: ${DB_USER}; updating password"
  gcloud sql users set-password "${DB_USER}" --instance="${INSTANCE_NAME}" --password="${DB_PASS}"
else
  echo "Creating DB user: ${DB_USER}"
  gcloud sql users create "${DB_USER}" --instance="${INSTANCE_NAME}" --password="${DB_PASS}"
fi

INSTANCE_CONNECTION_NAME="$(gcloud sql instances describe "${INSTANCE_NAME}" --format='value(connectionName)')"

cat <<EOF

Cloud SQL is ready.

Instance connection name:
  ${INSTANCE_CONNECTION_NAME}

Use this DATABASE_URL in API env (with Cloud SQL Proxy on localhost):
  postgres://${DB_USER}:${DB_PASS}@127.0.0.1:5432/${DB_NAME}?sslmode=disable

Next steps:
  1) Start Cloud SQL Proxy on VM or local machine.
  2) Run migration: db/migrations/000001_init.sql
  3) Start apps/api service.

EOF
