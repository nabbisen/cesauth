# TOTP (authenticator apps)

TOTP adds a second step after a **magic-link** sign-in: a six-digit code
from an authenticator app. Users turn it on for themselves. Passkey
sign-in never asks for it, because the device is supposed to have checked a
PIN, fingerprint or face ([ADR-009](../expert/adr/009-totp.md)). cesauth does
[not confirm that yet](../known-limitations.md#signing-in), so do not count a
passkey as two factors.

You cannot require TOTP for all users today.

## Turning it on

```sh
TOTP_KEY=$(openssl rand -base64 32)     # save this in your secret store
printf %s "$TOTP_KEY" | wrangler secret put TOTP_ENCRYPTION_KEY
```

```toml
# wrangler.toml
[vars]
TOTP_ENCRYPTION_KEY_ID = "totp-2026-01"
```

The key encrypts every user's authenticator secret in the database. The id
is a label stored beside each one.

Without the key, users cannot enrol: the page loads, but shows that TOTP
is not available. That is a valid way to run cesauth.

> **Never remove or replace the key once anyone has enrolled.** Those users
> are still asked for a code, and it can no longer be checked.

## Replacing the encryption key

cesauth reads one key only. There is no overlap period and no re-encryption
tool, and the stored key id is not used to choose a key. Replacing the key
therefore means that everyone enrols again:

1. Tell the affected users, and choose a time.
2. Replace the secret and the id, and deploy.
3. Remove the old enrolments:
   ```sh
   wrangler d1 execute cesauth --remote --command "
     DELETE FROM totp_recovery_codes;
     DELETE FROM totp_authenticators;"
   ```

Until they enrol again, those users sign in with the magic link alone.

### If the key is lost

Do the same. Users with an authenticator app cannot sign in by magic link
until step 3 is done.

## A user lost their phone

They can use a **recovery code**, shown once when they enrolled. Each code
works once.

If they have no recovery codes either, an operator has to remove the
enrolment. **Verify who is asking first**: this request is a common way to
take over an account.

```sh
USER_ID='…'
wrangler d1 execute cesauth --remote --command "
  DELETE FROM totp_recovery_codes WHERE user_id = '$USER_ID';
  DELETE FROM totp_authenticators WHERE user_id = '$USER_ID';"
```

Their next magic-link sign-in does not ask for a code. This writes nothing
to the audit log, so record it in your support system.

## What users experience

| Action | Result |
|---|---|
| Five wrong codes in one sign-in | The attempt ends, and they start again with a new magic link. |
| Turning TOTP off | Needs only a live session, not a code. The enrolment and all recovery codes are removed. |

These appear in the audit log as `mfa_enrolled`, `mfa_verified`,
`mfa_failed`, `mfa_locked_out`, `mfa_recovery_code_used` and
`mfa_disabled`. Repeated `mfa_locked_out` for one user means someone has
access to that user's mail.

## Unfinished enrolments

A user who opens the enrolment page and stops leaves an unconfirmed row.
It has no effect on sign-in. The daily run should remove rows older than
24 hours, but at present does so only on days when it also removes an
anonymous user. To clean up by hand:

```sh
wrangler d1 execute cesauth --remote --command "
  DELETE FROM totp_authenticators
  WHERE confirmed_at IS NULL AND created_at < unixepoch() - 86400;"
```

## How many users have it

```sh
wrangler d1 execute cesauth --remote --command "
  SELECT count(DISTINCT user_id) FROM totp_authenticators
  WHERE confirmed_at IS NOT NULL;"
```
