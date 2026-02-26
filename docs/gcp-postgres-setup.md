# GCP PostgreSQL Setup (Cloud SQL)

This project uses Cloud SQL for PostgreSQL with Cloud SQL Auth Proxy (no Docker).

If you need free-tier-compatible cost, use `docs/gcp-free-tier.md` instead (self-hosted Postgres on GCE `e2-micro`).

## Prerequisites

- `gcloud` installed and authenticated
- A GCP project with billing enabled
- `psql` installed for running migrations

## 1) Create Cloud SQL resources

Set variables and run the automation script:

```bash
export PROJECT_ID="your-project-id"
export REGION="us-central1"
export INSTANCE_NAME="pass-pg"
export DB_NAME="pass"
export DB_USER="pass_app"
export DB_PASS="replace-with-strong-password"

bash scripts/gcp/create-cloudsql.sh
```

Optional sizing overrides:

```bash
export CPU=2
export MEMORY=4GB
export DISK_SIZE_GB=20
export DB_VERSION=POSTGRES_16
export EDITION=ENTERPRISE
```

Note:
- `ENTERPRISE` allows custom `--cpu/--memory` machine sizing.
- `ENTERPRISE_PLUS` requires predefined performance tiers (`db-perf-optimized-*`).

## 2) Connect through Cloud SQL Auth Proxy

Find instance connection name:

```bash
gcloud sql instances describe "$INSTANCE_NAME" --format='value(connectionName)'
```

Start proxy locally:

```bash
./cloud-sql-proxy --port 5432 "project:region:instance"
```

## 3) Run DB migration

```bash
export DB_NAME="pass"
export DB_USER="pass_app"
export DB_PASS="replace-with-strong-password"

bash scripts/gcp/run-migration.sh
```

## 4) API database URL

When proxy is running on localhost:

```env
DATABASE_URL=postgres://pass_app:replace-with-strong-password@127.0.0.1:5432/pass?sslmode=disable
```

## 5) GCE VM systemd setup

On your Compute Engine VM:

1. Give the VM service account role `roles/cloudsql.client`.
2. Copy this repository to VM (for unit files/scripts).
3. Run:

```bash
sudo bash scripts/gcp/install-gce-services.sh
```

4. Edit env files:

- `/etc/pass/cloud-sql-proxy.env`
- `/etc/pass/pass-api.env`

5. Enable services:

```bash
sudo systemctl enable --now cloud-sql-proxy
sudo systemctl enable --now pass-api
```

6. Validate:

```bash
sudo systemctl status cloud-sql-proxy
sudo systemctl status pass-api
journalctl -u cloud-sql-proxy -f
journalctl -u pass-api -f
```

## Reference Files

- `scripts/gcp/create-cloudsql.sh`
- `scripts/gcp/run-migration.sh`
- `scripts/gcp/install-gce-services.sh`
- `infra/gcp/systemd/cloud-sql-proxy.service`
- `infra/gcp/systemd/pass-api.service`
- `infra/gcp/env/cloud-sql-proxy.env.example`
- `infra/gcp/env/pass-api.env.example`
