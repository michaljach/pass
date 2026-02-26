# Data Model (Phase 0)

## Principles
- Store ciphertext and wrapped keys, never plaintext secrets.
- Keep mutable sync state explicit through monotonically increasing revisions.
- Preserve historical versions for restore and forensic/audit workflows.

## Core Entities
- `users`: account identity, auth verifier, KDF parameters, key metadata.
- `devices`: trusted endpoints and per-device revocation status.
- `sessions`: refresh token families and rotation state.
- `vaults`: encrypted metadata and current revision counter.
- `vault_members`: membership and role.
- `vault_member_keys`: wrapped vault key blob per member/key version.
- `items`: current item pointer and tombstone state.
- `item_versions`: immutable encrypted versions with wrapped item key.
- `attachments`: encrypted object metadata and wrapped file keys.
- `sync_events`: ordered append-only account event stream for sync cursors.
- `audit_events`: security-relevant event log.

## Notes
- Search is client-side over decrypted local cache for zero-knowledge compatibility.
- `sync_events` are account-scoped for simple cursor semantics in MVP.
- Key rotation increments `key_version` on vault and adds new wrapped keys.

## Migration
- Initial schema lives in `db/migrations/000001_init.sql`.
- Uses UUID PKs and timestamp defaults in UTC.
- Includes indexes for sync and common query paths.
