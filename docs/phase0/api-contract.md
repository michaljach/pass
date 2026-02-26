# API Contract (Phase 0)

## General
- Base path: `/v1`.
- Auth: `Authorization: Bearer <access_token>`.
- Content type: `application/json`.
- IDs: UUID v4.
- Time format: RFC3339 UTC.
- Error shape:

```json
{
  "error": {
    "code": "conflict",
    "message": "base_revision is stale"
  }
}
```

## Auth and Session

### POST `/v1/auth/register`
Create account and bootstrap encrypted account material.

Request:
```json
{
  "email": "alice@example.com",
  "auth_verifier": "base64url",
  "kdf": {"alg":"argon2id","m":262144,"t":3,"p":1,"salt":"base64url"},
  "account_public_key": "base64url",
  "encrypted_account_material": {"v":1,"alg":"xchacha20poly1305","nonce":"...","aad":"...","ct":"..."},
  "device": {"name":"Alice MacBook","platform":"macos"}
}
```

Response `201`:
```json
{
  "user_id": "uuid",
  "device_id": "uuid",
  "access_token": "jwt",
  "refresh_token": "opaque",
  "expires_in": 900
}
```

### POST `/v1/auth/login`
Validate auth verifier flow and issue tokens.

### POST `/v1/auth/refresh`
Rotate refresh token and issue new access token.

### POST `/v1/auth/logout`
Revoke current refresh token.

### GET `/v1/me`
Return user profile, KDF parameters, key metadata, and device/session context.

## Devices

### GET `/v1/devices`
List trusted devices.

### DELETE `/v1/devices/{device_id}`
Revoke a device and all token families linked to it.

## Vaults

### GET `/v1/vaults`
List vault metadata visible to user.

Response item:
```json
{
  "vault_id": "uuid",
  "name_enc": {"v":1,"alg":"xchacha20poly1305","nonce":"...","aad":"...","ct":"..."},
  "description_enc": {"v":1,"alg":"xchacha20poly1305","nonce":"...","aad":"...","ct":"..."},
  "revision": 42,
  "role": "owner"
}
```

### POST `/v1/vaults`
Create vault and initial wrapped vault key for creator.

### PATCH `/v1/vaults/{vault_id}`
Update encrypted vault metadata.

### DELETE `/v1/vaults/{vault_id}`
Soft-delete vault (owner only).

## Vault Membership and Sharing

### GET `/v1/vaults/{vault_id}/members`
List members and roles.

### POST `/v1/vaults/{vault_id}/members`
Invite/add member with wrapped vault key blob.

Request:
```json
{
  "email": "bob@example.com",
  "role": "editor",
  "wrapped_vault_key": {"v":1,"alg":"xchacha20poly1305","nonce":"...","aad":"...","ct":"..."}
}
```

### PATCH `/v1/vaults/{vault_id}/members/{user_id}`
Change role.

### DELETE `/v1/vaults/{vault_id}/members/{user_id}`
Remove member (requires key rotation flow on client).

## Items

### GET `/v1/vaults/{vault_id}/items`
List item headers with pagination and cursor.

Response:
```json
{
  "items": [
    {
      "item_id": "uuid",
      "latest_version": 5,
      "deleted": false,
      "updated_at": "2026-02-26T00:00:00Z"
    }
  ],
  "next_cursor": "opaque"
}
```

### GET `/v1/vaults/{vault_id}/items/{item_id}`
Fetch latest encrypted item payload and wrapped item key.

### POST `/v1/vaults/{vault_id}/items`
Create item.

Request:
```json
{
  "item_id": "uuid",
  "base_revision": 42,
  "wrapped_item_key": {"v":1,"alg":"xchacha20poly1305","nonce":"...","aad":"...","ct":"..."},
  "payload_enc": {"v":1,"alg":"xchacha20poly1305","nonce":"...","aad":"...","ct":"..."}
}
```

Response `201`:
```json
{
  "revision": 43,
  "item_version": 1
}
```

### PUT `/v1/vaults/{vault_id}/items/{item_id}`
Update item. Requires current `base_revision`. Returns `409` on conflict.

### DELETE `/v1/vaults/{vault_id}/items/{item_id}`
Soft-delete item.

### GET `/v1/vaults/{vault_id}/items/{item_id}/versions`
List encrypted historical versions.

### POST `/v1/vaults/{vault_id}/items/{item_id}/restore`
Restore deleted item.

## Sync

### GET `/v1/sync?cursor=<opaque>&limit=200`
Return all vault/item/member changes since cursor.

Response:
```json
{
  "changes": [
    {
      "type": "item.updated",
      "vault_id": "uuid",
      "item_id": "uuid",
      "revision": 43,
      "at": "2026-02-26T00:00:00Z"
    }
  ],
  "next_cursor": "opaque"
}
```

Cursor semantics:
- Cursor encodes `(user_id, last_seen_global_sequence)`.
- Events are immutable and ordered by sequence.
- Clients treat missing events as fatal and perform full vault resync.

## Attachments

### POST `/v1/vaults/{vault_id}/attachments/presign-upload`
Request presigned URL(s) for encrypted chunk upload.

### POST `/v1/vaults/{vault_id}/attachments/complete`
Finalize metadata after upload.

Request includes wrapped file key and encrypted metadata:
```json
{
  "attachment_id": "uuid",
  "item_id": "uuid",
  "object_key": "attachments/tenant/...",
  "size_bytes": 12345,
  "chunk_count": 3,
  "wrapped_file_key": {"v":1,"alg":"xchacha20poly1305","nonce":"...","aad":"...","ct":"..."},
  "meta_enc": {"v":1,"alg":"xchacha20poly1305","nonce":"...","aad":"...","ct":"..."}
}
```

### GET `/v1/vaults/{vault_id}/attachments/{attachment_id}/presign-download`
Issue presigned download URL for encrypted object.

## Live Sync Transport

### GET `/v1/sync/stream?cursor=<seq>&access_token=<jwt>`
Server-Sent Events stream for near-real-time updates.

Notes:
- `Authorization: Bearer` is preferred when available.
- `access_token` query fallback is included for browser extension/EventSource compatibility.
- Stream emits `change` events containing the same shape as `/v1/sync` entries.

## Audit

### GET `/v1/audit/events`
List security-relevant events for account owner/admin.

Event examples:
- `auth.login.success`
- `auth.login.failed`
- `session.revoked`
- `device.revoked`
- `vault.member.added`
