# `prompt` and `max_age`

These two parameters of `/authorize` control whether an existing session is
good enough.

## `prompt`

| Value | Result |
|---|---|
| not sent | Use the session if there is one; otherwise ask the user to sign in |
| `none` | Never show anything. Without a usable session, redirect back with `error=login_required`. |
| `login` | Always ask the user to sign in, even with a session |
| `consent`, `select_account` | `400 invalid_request`. cesauth has no such screens, and refuses instead of ignoring the request. |
| `none login` | `400 invalid_request` |

`prompt=login` does not end the existing session. It only ignores it for
this request.

`prompt=none` can only ever return `login_required`. cesauth does not use
`interaction_required` or `account_selection_required`.

## `max_age`

The number of seconds since the user signed in. A session older than this
is treated as if it did not exist:

```text
usable if  now − session.created_at ≤ max_age
```

Using a session does not make it younger; only signing in again does.
`max_age=0` means "sign in now". A negative value is refused, and a value
that is not a number is ignored.

## `auth_time`

Every ID token has an `auth_time`. After a real sign-in it is correct. After
a silent one it is the current time, not the time the session was created,
so **it cannot prove that the user signed in recently**. Send `max_age` or
`prompt=login` instead. See
[Known limitations](../known-limitations.md#tokens-and-sessions).
