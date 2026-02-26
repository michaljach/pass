# Threat Model (Phase 0)

## Scope
- Product: open-source password manager, AWS-first deployment, self-hosted single-tenant.
- Clients: web app (React/Vite) and future browser extension.
- Server: Go API, PostgreSQL, S3 object storage.

## Security Goals
- Zero-knowledge storage: server cannot decrypt vault data.
- Confidentiality and integrity for vault items and attachments.
- Strong resistance to offline cracking after DB or backup compromise.
- Safe multi-device sync with replay/conflict protections.
- Revocable sessions and device access.

## Assets
- Master password (never sent to server as plaintext).
- Account and vault encryption keys.
- Encrypted vault items and attachment blobs.
- Session tokens and device credentials.
- Audit and recovery metadata.

## Trust Boundaries
- Untrusted network between client and API.
- Semi-trusted server for availability and policy enforcement only.
- Untrusted storage at rest for database snapshots and S3 objects.
- Trusted client runtime only while unlocked.

## Adversaries
- Internet attacker intercepting/altering traffic.
- Attacker with stolen DB snapshot and object storage data.
- Malicious or compromised admin of self-hosted environment.
- Credential stuffing attacker targeting auth endpoints.
- Malware on endpoint client (out of core crypto scope, partially mitigated).

## Primary Threats and Mitigations

### 1) DB/S3 Exfiltration
- Threat: attacker steals encrypted records and wrapped keys.
- Mitigations:
  - Client-side encryption with XChaCha20-Poly1305 per item and per file chunk.
  - Argon2id key derivation with memory-hard settings and per-user salt.
  - Separate key wrapping layers (account -> vault -> item).
  - No plaintext secrets stored server-side.

### 2) MITM / API Tampering
- Threat: modified payloads, replayed requests, token theft.
- Mitigations:
  - HTTPS only, HSTS, modern TLS config.
  - Authenticated encryption with associated data (AAD includes IDs/version).
  - Short-lived access tokens + rotating refresh tokens + token family invalidation.
  - Request idempotency and monotonic sync revision checks.

### 3) Brute Force / Credential Stuffing
- Threat: online and offline guessing of login credentials.
- Mitigations:
  - Server-side Argon2id for auth verifier.
  - Rate limiting per IP and per account, exponential backoff and lockouts.
  - Optional WebAuthn/passkey second factor in Phase 3.
  - Breach password checks and password strength policies.

### 4) Malicious Server Operator
- Threat: API serves manipulated JS or modified encrypted payloads.
- Mitigations:
  - Signed client releases with deterministic build pipeline.
  - Subresource integrity and strict CSP where feasible.
  - Signature verification on critical objects (Ed25519 signing keys per account).
  - Transparent audit logs for key events.

### 5) Lost/Stolen Device
- Threat: attacker uses existing session and cached data.
- Mitigations:
  - Local vault lock with timeout and explicit memory wipe on lock/logout.
  - Device-bound sessions listed/revocable from account settings.
  - Refresh token rotation and revocation propagation during sync.

## Assumptions
- Cryptographic libraries are correctly implemented (libsodium/WebCrypto).
- Endpoint OS/browser may still be compromised by malware (cannot be fully prevented).
- Self-hosted operator secures infra baseline (patching, IAM, backups, TLS).

## Out of Scope for Phase 0
- Full formal cryptographic proof.
- Hardware-backed key storage on all platforms.
- Anti-malware guarantees on client endpoints.

## Security Requirements for Phase 1 Start
- Complete crypto envelope tests with fixed vectors.
- Mandatory transport hardening and auth abuse controls.
- Audit trail for auth/session/device lifecycle events.
- Recovery and key rotation flows documented before beta.
