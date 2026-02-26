# Lessons

- When proposing initial architecture, confirm frontend framework preference early. Default to React only if user has not stated a preference.
- For this project, keep deployment assumptions AWS-first and no-Docker by default.
- For sync-sensitive product requirements (web + extension), include a live transport (SSE/WebSocket) in the first vertical slice, not only polling.
- When users report a UI button "does nothing", prefer server-backed action paths over cached in-memory state and show explicit success feedback in the UI.
- When API suddenly returns 500 for DB-backed endpoints in local dev, first verify supporting connectivity processes (SSH tunnel/proxy) before changing endpoint logic.
- In React dev UX, avoid accidental duplicate/triple API calls by deduplicating refresh fetches and not relying on StrictMode effect behavior for networking-heavy views.
- When restoring sessions, gate live-sync-triggered refreshes during hydration and persist sync cursor to avoid replay-driven request bursts after page reload.
