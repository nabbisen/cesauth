# Sessions

A session starts when a user signs in with a passkey or a magic link. The
browser holds a signed cookie; the server holds the real state in a Durable
Object, so a session can be ended at any time. The reasoning is in
[ADR-012](./adr/012-sessions.md).

## The cookie

```text
__Host-cesauth_session = <base64url JSON>.<base64url HMAC-SHA256>
Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=<SESSION_TTL_SECS>
```

```json
{
  "session_id":  "<uuid>",
  "user_id":     "<user id>",
  "auth_method": "passkey",
  "issued_at":   1715712445,
  "expires_at":  1716317245
}
```

`auth_method` is `passkey` or `magic_link`. The content is signed, not
encrypted. The signature is checked, in constant time, before the content
is parsed.

It is signed with `SESSION_COOKIE_KEY`, not with the JWT key, so losing one
does not expose the other. Replacing the key signs everyone out. A JWT is
not used, because no one but cesauth ever reads this cookie.

## How long it lasts

| Limit | Variable | Default |
|---|---|---|
| Absolute, from sign-in | `SESSION_TTL_SECS` | 7 days |
| Idle, since last use | `SESSION_IDLE_TIMEOUT_SECS` | 30 minutes; `0` turns it off |

Where they are applied:

| Place | Absolute limit | Idle limit | Revocation |
|---|---|---|---|
| `/me/…` pages | Yes | Yes | Yes |
| `/authorize` | Yes, through the cookie | **No** | Yes |

So a user who has been away for an hour must sign in again to manage the
account, but can still be signed in silently to an application. See
[Known limitations](../known-limitations.md#tokens-and-sessions).

The idle check and the update of "last used" happen together inside the
Durable Object, so two requests cannot interfere. If both limits have
passed, the absolute one is reported.

## Ending a session

| Who | How | Audit event |
|---|---|---|
| The user, this browser | `POST /logout` | `session_revoked` |
| The user, one other session | `/me/security/sessions` | `session_revoked_by_user` |
| The user, all others | "Sign out all other sessions" on the same page | `session_revoked_by_user` |
| An administrator | [`DELETE /admin/sessions/:id`](./admin-operations.md#end-a-users-sessions) | `admin_session_revoked` |
| Time | Next visit to a `/me/…` page | `session_idle_timeout`, `session_absolute_timeout` |

Ending a session does **not** revoke refresh tokens that applications
already have. Revoke those at `/revoke`, or wait until they expire.

The new sign-in itself is recorded as `webauthn_verified` or
`magic_link_verified`. The kinds `session_started` and
`session_revoked_by_admin` exist in the code but are never written, so do
not build alerts on them.

## The session list

`/me/security/sessions` shows the user's sessions, newest first. A Durable
Object cannot be searched by user, so a D1 table, `user_sessions`, serves
as an index. The Durable Object always wins if the two disagree.

- "Last used" is not in the index, because it would mean a database write
  for every request. The list shows when each session started.
- The current session cannot be ended here; the user signs out instead.
- Asking for someone else's session id gives `403`. A session that is
  already over is treated as success.

A daily task compares the index with the Durable Objects, and a second one
can repair it. Repair is off unless `SESSION_INDEX_AUTO_REPAIR` is `"true"`.
See [Cron triggers](../deployment/cron-triggers.md).
