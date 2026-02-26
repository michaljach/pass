# Cryptography Specification (Phase 0)

## Design Principles
- Zero-knowledge: plaintext encryption keys and vault contents never persist server-side.
- Envelope encryption: separate keys for account, vault, item, and attachment scopes.
- Misuse resistance: modern AEAD with unique nonces and strict AAD binding.
- Algorithm agility: all payloads include version and algorithm identifiers.

## Primitives
- KDF: Argon2id.
- Symmetric AEAD: XChaCha20-Poly1305 (libsodium).
- Signatures: Ed25519.
- Hashing: SHA-256 for non-password hashing needs.
- Randomness: cryptographically secure RNG from platform APIs.

## Argon2id Parameters (Initial)
- `m_cost`: 262144 KiB (256 MiB) target on desktop.
- `t_cost`: 3.
- `p_cost`: 1.
- Salt: 16 bytes random per account.
- Output length: 32 bytes.

Notes:
- Clients may calibrate downward for constrained devices, but must stay above policy floor.
- KDF parameters are stored per user and versioned for future upgrades.

## Key Hierarchy
1. User enters master password.
2. `master_key = Argon2id(master_password, user_salt, params)`.
3. `account_unlock_key` unwraps `encrypted_account_private_material`.
4. Account material contains:
   - `account_encryption_key` (AEK, symmetric)
   - `account_signing_private_key` (Ed25519)
5. For each vault:
   - `vault_key` (symmetric, random 32 bytes)
   - Stored as `wrapped_vault_key_for_user = AEAD_Encrypt(AEK, vault_key)`
6. For each item:
   - `item_key` (symmetric, random 32 bytes)
   - `wrapped_item_key = AEAD_Encrypt(vault_key, item_key)`
   - Item payload encrypted with `item_key`.

## Ciphertext Envelope Format

```json
{
  "v": 1,
  "alg": "xchacha20poly1305",
  "kid": "vault-or-item-key-id",
  "nonce": "base64url",
  "aad": "base64url",
  "ct": "base64url"
}
```

Envelope rules:
- `aad` binds immutable metadata (`tenant_id`, `vault_id`, `item_id`, `version`).
- Nonce length: 24 bytes for XChaCha20-Poly1305.
- `ct` includes auth tag as provided by AEAD output.

## Item Payload Structure (Decrypted Plaintext)

```json
{
  "type": "login",
  "title": "Example",
  "fields": [
    {"id":"username","kind":"text","value":"alice"},
    {"id":"password","kind":"concealed","value":"..."}
  ],
  "uris": ["https://example.com"],
  "totp": {"secret":"...","period":30,"digits":6},
  "tags": ["work"],
  "notes": "optional",
  "created_at": "2026-02-26T00:00:00Z",
  "updated_at": "2026-02-26T00:00:00Z"
}
```

## Sharing Model
- Sender decrypts vault key locally.
- Sender fetches recipient public encryption key material.
- Sender wraps vault key for recipient and uploads wrapped blob.
- Server stores wrapped key but never sees raw vault key.
- Membership removal rotates vault key and re-wraps for remaining members.

## Attachment Encryption
- Generate random `file_key` per attachment.
- Encrypt file in chunks client-side with unique nonce per chunk.
- Upload encrypted chunks to object storage.
- Store `wrapped_file_key = AEAD_Encrypt(vault_key, file_key)` in DB metadata.

## Signing and Integrity
- Clients sign critical mutation manifests (optional in MVP, required pre-GA).
- Signatures use Ed25519 over canonical JSON bytes.
- Server validates signature format and stores signature for client-side trust checks.

## Rotation Policy
- KDF upgrades: re-derive on unlock and re-wrap account material.
- Vault key rotation: triggered on member removal or compromise event.
- Session compromise: revoke token family and force re-auth + re-unlock.

## Recovery Model (Planned)
- Recovery code generated client-side and shown once.
- Recovery secret wraps a recovery key, never storing plaintext seed server-side.
- Recovery workflow must require out-of-band confirmation.
