# Pass (AWS-First Password Manager MVP)

This repository contains a Phase 1 vertical slice for an open-source, self-hosted password manager:

- `apps/api`: Go API (single binary, no Docker)
- `apps/web`: React + Vite SPA (minimal UI)
- `db/migrations`: PostgreSQL schema
- `docs/phase0`: threat model, crypto and API specs

Implemented flow:

1. Register and login (verifier-based auth)
2. Unlock with client-side key derivation
3. Create encrypted vault
4. Create encrypted item
5. Sync via cursor API and live SSE stream

Phase 2 additions:

6. List vaults with wrapped vault keys for client rehydration
7. List/get/update/delete/restore item lifecycle endpoints
8. Item version history endpoint and minimal UI to inspect versions

Phase 3 additions:

9. Production-style routed SPA shell with sidebar + topbar (`/vaults`, `/activity`, `/settings`)
10. Responsive full-frame layout suitable for extension of team/admin features

## Live Sync (Web and Extension)

The API exposes two sync interfaces:

- Pull: `GET /v1/sync?cursor=<seq>&limit=<n>`
- Live: `GET /v1/sync/stream?cursor=<seq>&access_token=<jwt>` (SSE)

Browser extension and web app can both subscribe to `/v1/sync/stream`; when a password is added on web, extension receives the event and can pull the changed item list immediately.

See `docs/live-sync-extension.md` for extension integration details.

## Local Setup (No Docker)

## 1) PostgreSQL

Create a local DB named `pass` and run migration:

```bash
psql "postgres://postgres:postgres@localhost:5432/pass?sslmode=disable" -f db/migrations/000001_init.sql
```

## 2) API

```bash
cp apps/api/.env.example apps/api/.env
cd apps/api
go mod tidy
go run ./cmd/api
```

## 3) Web

```bash
cp apps/web/.env.example apps/web/.env
cd apps/web
npm install
npm run dev
```

Open `http://localhost:5173`.

## Build Verification

```bash
cd apps/api && go build ./...
cd apps/web && npm run build
```

## Notes

- This MVP stores ciphertext blobs and wrapped keys only on the server.
- Frontend currently uses Argon2id (`@noble/hashes`) + AES-256-GCM envelopes for the vertical slice implementation.
- Next hardening step is PAKE-ready login evolution and worker-based crypto offloading.

## Cloud Setup

- GCP Cloud SQL + systemd setup guide: `docs/gcp-postgres-setup.md`
- GCP near-zero-cost mode (free-tier-compatible): `docs/gcp-free-tier.md`
