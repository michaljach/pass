# Browser Extension Live Sync

Use the same sync contract as web client.

## Initial Catch-Up

1. Read last known cursor from extension storage (default `0`).
2. Call `GET /v1/sync?cursor=<cursor>&limit=200` with bearer token.
3. Apply changes and persist returned `next_cursor`.

## Live Stream

Open SSE stream:

`GET /v1/sync/stream?cursor=<cursor>&access_token=<jwt>`

Event type: `change`

Payload shape:

```json
{
  "seq": 44,
  "type": "item.created",
  "vault_id": "uuid",
  "item_id": "uuid",
  "payload": {"revision": 44, "item_version": 1},
  "at": "2026-02-26T00:00:00Z"
}
```

On each event:

1. Update local cache and icon state.
2. Persist latest `seq` as cursor.
3. If stream disconnects, reconnect with last stored cursor.

## Security Notes

- Prefer bearer header when transport supports custom headers.
- Query token fallback exists for EventSource compatibility.
- Keep access token short-lived and rotate refresh tokens via auth flow.
