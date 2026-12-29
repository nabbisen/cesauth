# Error messages and what they reveal

An error must help the user without helping an attacker. The rule:

> **Never tell someone who has not proved who they are whether an account
> exists.**

Details go to the operational log and the audit log, where only operators
see them.

## What each flow reveals

| Flow | What the user sees | Reveals that an account exists? |
|---|---|---|
| Requesting a magic link | "Check your inbox", always | No |
| Requesting one too often | The same page | No |
| Wrong, expired or used magic-link code | One message for all | No |
| Passkey sign-in | A `kind`, such as `unknown_credential` | Only for a credential id the caller already has. Ids are long random values, so they cannot be guessed. |
| Exchanging a code, refreshing | `invalid_grant` for every cause | No |
| Revoking a token | `200`, always | No |
| Introspection | `{"active":false}` for every cause | No |

The passkey exception is deliberate. "This passkey is not registered here"
helps a user who picked the wrong one, and an attacker learns nothing new.

## Timing

A request for a known address can take a different time from one for an
unknown address, because only the first sends mail. cesauth does not try to
hide this. The rate limit makes it slow to exploit, but does not prevent it.

## When you add an error

1. Return a `CoreError`. `crates/backend/src/error.rs` maps it to a status
   and an OAuth error code.
2. Log the exact cause under a [sensitive category](./logging.md#categories).
3. If two causes would tell an attacker something, map them to the same
   response, and add a test that they are equal.

[Error codes](../appendix/error-codes.md) lists the responses.
