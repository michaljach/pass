# GCP Free-Tier Mode

Cloud SQL does not have an always-free tier. For near-zero cost on GCP, run PostgreSQL on a Compute Engine `e2-micro` VM in a free-tier-eligible region.

## What changed

- Managed Cloud SQL instance is stopped (`activationPolicy=NEVER`) to avoid compute charges.
- Free-tier-compatible path uses self-hosted Postgres on GCE.

To stop an existing Cloud SQL instance:

```bash
gcloud sql instances patch pass-pg --activation-policy=NEVER --quiet
```

## 1) Provision free-tier Postgres VM

```bash
export PROJECT_ID="pass-488617"
export ZONE="us-central1-a"
export VM_NAME="pass-free-pg"
export DB_NAME="pass"
export DB_USER="pass_app"

bash scripts/gcp/create-free-tier-postgres-vm.sh
```

The script prints the generated DB password if you did not set `DB_PASS`.

## 2) Connect from local machine (SSH tunnel)

```bash
gcloud compute ssh pass-free-pg --zone us-central1-a -- -N -L 5432:127.0.0.1:5432
```

In another terminal, run migration:

```bash
export DB_NAME="pass"
export DB_USER="pass_app"
export DB_PASS="<password-from-script-output>"

bash scripts/gcp/run-migration.sh
```

## 3) API env

Use local tunnel endpoint:

```env
DATABASE_URL=postgres://pass_app:<password>@127.0.0.1:5432/pass?sslmode=disable
```

## Notes

- Free-tier eligibility depends on billing account, usage caps, and region.
- Even in free-tier mode, storage/egress beyond allowances is billable.
- For production security, keep Postgres bound to localhost and access through SSH or co-located API.
