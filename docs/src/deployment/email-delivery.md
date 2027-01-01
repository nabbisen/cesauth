# Email delivery (Magic Link)

cesauth sends two kinds of mail: sign-in codes, and links that accept an
invitation. It does not run a mail server. You give it a route, and it
makes one HTTP call per message.

## Which route is used

The first match wins:

| Condition | What happens |
|---|---|
| `WRANGLER_LOCAL = "1"` | Nothing is sent. The code is printed in the `wrangler dev` terminal. |
| A `MAGIC_LINK_MAILER` service binding exists | Your own mail Worker is called. |
| `MAILER_PROVIDER_URL`, `MAILER_PROVIDER_AUTH_HEADER` **and** `MAILER_PROVIDER_FROM_ADDRESS` are all set | The provider's HTTPS API is called. |
| Otherwise | Nothing is sent. Each attempt is recorded as `magic_link_delivery_failed`. |

If one of the three provider settings is missing, the last row applies.
The user always sees "check your inbox", so a misconfiguration is visible
only in the audit log.

## Option A — your own mail Worker

This is the flexible choice. It works with any provider, and lets you
write the message yourself.

```toml
[[services]]
binding = "MAGIC_LINK_MAILER"
service = "your-mail-worker"
```

Your Worker receives a `POST` with this JSON, and should answer `2xx` once
the message is accepted:

```json
{
  "recipient": "user@example.com",
  "handle":    "2f0c…",
  "code":      "ABCD2345",
  "locale":    "ja",
  "tenant_id": "tenant-default",
  "reason":    "initial_auth"
}
```

- `reason` is `initial_auth` or `anonymous_promote`.
- **For an invitation, `code` is a complete URL**, and `reason` is still
  `initial_auth`. Check whether `code` starts with `https://`, and word the
  message to match.
- `code` signs the user in. Do not log or store it.

## Option B — a provider's HTTPS API

cesauth sends a **SendGrid v3** request body with a single `Authorization`
header. A provider that expects another shape needs Option A.

```sh
wrangler secret put MAILER_PROVIDER_URL           # https://api.sendgrid.com/v3/mail/send
wrangler secret put MAILER_PROVIDER_AUTH_HEADER   # Bearer SG.xxxxx
wrangler secret put MAILER_PROVIDER_FROM_ADDRESS  # noreply@example.com
wrangler secret put MAILER_PROVIDER_FROM_NAME     # optional
```

The message text is fixed, in English or Japanese, and is worded for a
sign-in code. Invitations use the same text around their link.

The call is made while the user waits, so a slow provider slows the
sign-in page.

## Option C — no mail

**Nobody new can sign in without mail.** A passkey can only be added after
signing in, and a first sign-in needs a mailed code. cesauth also has
[no page for adding a passkey](../known-limitations.md#signing-in) yet. Run
without mail only if every user already has a passkey, and you accept that
a user who loses it cannot get back in.

## Local development

`wrangler dev` with `WRANGLER_LOCAL="1"` prints one line per message:

```text
[magic_link dev] recipient=bob@example.com handle=2f0c… code=ABCD2345 reason=…
```

## Monitoring

| Audit event | `reason` contains | Meaning |
|---|---|---|
| `magic_link_delivered` | | The route accepted the message. |
| `magic_link_delivery_failed` | `kind=not_configured` | No route is configured. |
| `magic_link_delivery_failed` | `kind=permanent` | The provider rejected it. Check the credentials and sender. |
| `magic_link_delivery_failed` | `kind=transient` | Temporary failure. The user can try again. |

```sh
wrangler d1 execute cesauth --remote --command "
  SELECT kind, reason, count(*) AS n FROM audit_events
  WHERE kind IN ('magic_link_delivered', 'magic_link_delivery_failed')
    AND ts > unixepoch('now', '-1 day')
  GROUP BY kind, substr(reason, instr(reason, 'kind='));"
```

"Delivered" means the provider accepted the message, not that it reached
the inbox. cesauth does not process bounces; watch those at the provider.
A failed invitation mail is not in the audit log. It appears only as a
`magic` log line, which is hidden unless `LOG_EMIT_SENSITIVE` is on.
