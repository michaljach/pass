# Phase 0 Plan

## Checklist
- [x] Confirm Phase 0 scope for AWS-first, self-hosted single-tenant deployment.
- [x] Define a threat model for zero-knowledge password manager architecture.
- [x] Define the cryptography specification (algorithms, key hierarchy, envelopes, rotation).
- [x] Define API contracts for auth, sync, vaults, items, sharing, and attachments.
- [x] Define initial PostgreSQL schema and migration for Phase 1 implementation.
- [x] Add a short review with risks and follow-up actions.

## Review
- Produced aligned Phase 0 specs in `docs/phase0/` and SQL schema in `db/migrations/000001_init.sql`.
- Kept server data model zero-knowledge friendly: ciphertext and wrapped keys only.
- Open risks to resolve before coding: PAKE vs verifier-based auth hardening, vault key rotation UX, and sync conflict merge policy.

# Phase 1 Vertical Slice Plan

## Checklist
- [x] Choose auth hardening baseline: verifier-based auth now with PAKE-ready API extension point.
- [x] Scaffold backend service (`apps/api`) with config, routing, auth middleware, and DB wiring.
- [x] Implement vertical slice endpoints: register, prelogin/login, me, create vault, create item, sync.
- [x] Add live sync endpoint for browser extension pickup (`/v1/sync/stream` via SSE).
- [x] Scaffold frontend SPA (`apps/web`) with minimal UI and client crypto helpers.
- [x] Wire frontend to backend for register/login/unlock, create vault, create encrypted item, and sync feed.
- [x] Add run instructions for local non-Docker setup.
- [x] Verify backend builds and frontend typecheck/build.

## Review
- Backend compiled successfully with `go build ./...` in `apps/api`.
- Frontend typechecked and built with `npm run build` in `apps/web`.
- Live sync is implemented with cursor polling + SSE stream so extension clients can receive web changes in near real time.
- Frontend crypto for this slice uses Argon2id + AES-256-GCM; migrate to full XChaCha20-Poly1305/libsodium implementation during hardening.

# GCP PostgreSQL Enablement Plan

## Checklist
- [x] Add automation script to create Cloud SQL PostgreSQL instance, DB, and app user.
- [x] Add systemd units and env templates for Cloud SQL Proxy and API service on GCE.
- [x] Add step-by-step GCP setup and connection guide for local and VM usage.
- [x] Verify script syntax and update README pointers.

## Review
- Added Cloud SQL provisioning script in `scripts/gcp/create-cloudsql.sh`.
- Added migration runner in `scripts/gcp/run-migration.sh` and VM bootstrap in `scripts/gcp/install-gce-services.sh`.
- Added service units in `infra/gcp/systemd/` and environment templates in `infra/gcp/env/`.
- Added deployment guide in `docs/gcp-postgres-setup.md` and linked it from `README.md`.

# GCP Execution Plan

## Checklist
- [x] Install Google Cloud CLI on this machine.
- [x] Verify gcloud auth and active project context.
- [x] Run Cloud SQL provisioning script with concrete environment values.
- [x] Start Cloud SQL Proxy and apply DB migration.
- [x] Update app env to Cloud SQL proxy URL and start API for verification.

## Review
- Installed `gcloud` and `psql` (`libpq`) locally and authenticated against project `pass-488617`.
- Provisioned Cloud SQL PostgreSQL instance `pass-pg`, database `pass`, and user `pass_app`.
- Ran migration `db/migrations/000001_init.sql` through Cloud SQL Proxy.
- Updated `apps/api/.env` to use Cloud SQL proxy URL and restarted API successfully (`/healthz` OK).

# Free Tier Migration Plan

## Checklist
- [x] Move from Cloud SQL paid instance to free-tier-compatible database hosting on GCE e2-micro.
- [x] Add provisioning automation for a free-tier PostgreSQL VM.
- [x] Add docs for free-tier setup and operational caveats.
- [x] Keep Cloud SQL stopped to avoid further compute charges.

## Review
- Cloud SQL `pass-pg` is now stopped (`activationPolicy=NEVER`, state `STOPPED`).
- Provisioned `pass-free-pg` in `us-central1-a` on `e2-micro` with local Postgres.
- Migrated schema to free-tier VM Postgres through SSH tunnel (`localhost:55432`).
- Repointed local API env to free-tier DB tunnel and verified register + health endpoints.

# Phase 2 (Vault and Item Management)

## Checklist
- [x] Implement backend read and lifecycle endpoints for vaults/items (list/get/update/delete/restore/versions).
- [x] Emit sync events for item updates/deletes/restores to keep web and extension clients in lock-step.
- [x] Extend frontend API client and app state to load vaults/items from backend after login.
- [x] Add minimal UI to view items, edit item credentials, delete/restore, and inspect version history.
- [x] Verify API build and frontend build after phase changes.

## Review
- Added backend routes and handlers for vault listing and full item lifecycle operations, including version history.
- Added fan-out sync event helper for item created/updated/deleted/restored events.
- Updated frontend data layer and UI to load/decrypt vaults and items from backend, edit items, toggle delete/restore, and inspect versions.
- Verified `go build ./...` for API and `npm run build` for web.
- Ran API lifecycle smoke test covering create/update/delete/restore/list/get/versions successfully.
- Fixed item `Load` UX by rehydrating from backend on click and showing explicit loaded feedback.
- Resolved `prelogin` 500 in local free-tier setup by restoring required SSH DB tunnel (`localhost:55432`).
- Reduced duplicate/triple item detail requests by adding in-flight refresh dedupe and removing React StrictMode wrapper in dev entrypoint.
- Added browser refresh session persistence by storing/restoring encrypted-session metadata in localStorage.
- Reduced duplicate vault item list requests after browser refresh by persisting sync cursor and pausing SSE-triggered refresh during session hydration.
- Refreshed the frontend visual language to a cleaner minimal style with shadcn-like neutral surfaces, subtle borders, compact controls, and variant buttons.

# Phase 3 (Production UI Routing)

## Checklist
- [x] Add client-side routing structure with dedicated authenticated app shell.
- [x] Build production-like left sidebar navigation and top bar layout.
- [x] Split current monolithic UI into route views (vault workspace, activity, settings, auth).
- [x] Keep all existing item lifecycle and sync behaviors working with routed UI.
- [x] Update styles for a full app frame (desktop/mobile responsive).
- [x] Verify frontend build and key workflows after refactor.

## Review
- Added React Router-based navigation and authenticated app shell with left sidebar and topbar.
- Refactored frontend app into routed sections (`/vaults`, `/vaults/:vaultID`, `/activity`, `/settings`) while preserving lifecycle actions.
- Upgraded styling to a full production-like frame with responsive behavior and consistent control variants.
- Verified with `npm run build` in `apps/web`.
