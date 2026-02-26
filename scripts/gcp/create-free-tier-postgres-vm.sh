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

PROJECT_ID="${PROJECT_ID:-}"
if [[ -n "${PROJECT_ID}" ]]; then
  gcloud config set project "${PROJECT_ID}" >/dev/null
fi

ZONE="${ZONE:-us-central1-a}"
VM_NAME="${VM_NAME:-pass-free-pg}"
MACHINE_TYPE="${MACHINE_TYPE:-e2-micro}"
DISK_SIZE_GB="${DISK_SIZE_GB:-20}"
DB_NAME="${DB_NAME:-pass}"
DB_USER="${DB_USER:-pass_app}"
DB_PASS="${DB_PASS:-}"

if [[ -z "${DB_PASS}" ]]; then
  DB_PASS="$(openssl rand -hex 24)"
fi

STARTUP_SCRIPT="$(mktemp)"
trap 'rm -f "${STARTUP_SCRIPT}"' EXIT

sed \
  -e "s|\${DB_NAME:-pass}|${DB_NAME}|g" \
  -e "s|\${DB_USER:-pass_app}|${DB_USER}|g" \
  -e "s|\${DB_PASS:?DB_PASS is required}|${DB_PASS}|g" \
  "$(dirname "$0")/gce-postgres-startup.sh" > "${STARTUP_SCRIPT}"

if gcloud compute instances describe "${VM_NAME}" --zone "${ZONE}" >/dev/null 2>&1; then
  echo "VM already exists: ${VM_NAME}"
else
  gcloud compute instances create "${VM_NAME}" \
    --zone "${ZONE}" \
    --machine-type "${MACHINE_TYPE}" \
    --image-family debian-12 \
    --image-project debian-cloud \
    --boot-disk-type pd-standard \
    --boot-disk-size "${DISK_SIZE_GB}GB" \
    --metadata-from-file startup-script="${STARTUP_SCRIPT}" \
    --tags pass-api
fi

cat <<EOF

Free-tier style PostgreSQL VM is ready (or already exists).

VM:
  ${VM_NAME}
Zone:
  ${ZONE}

DB credentials:
  DB_NAME=${DB_NAME}
  DB_USER=${DB_USER}
  DB_PASS=${DB_PASS}

If API runs on same VM, use:
  DATABASE_URL=postgres://${DB_USER}:${DB_PASS}@127.0.0.1:5432/${DB_NAME}?sslmode=disable

If API runs elsewhere, use SSH tunnel:
  gcloud compute ssh ${VM_NAME} --zone ${ZONE} -- -N -L 5432:127.0.0.1:5432

Then run migration from your machine:
  DB_NAME=${DB_NAME} DB_USER=${DB_USER} DB_PASS=${DB_PASS} bash scripts/gcp/run-migration.sh

EOF
