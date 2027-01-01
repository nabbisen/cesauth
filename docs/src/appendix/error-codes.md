# Error codes

Most endpoints answer errors with JSON such as `{"error":"invalid_grant"}`
and no explanation. The reason is in the logs or the audit log; see
[Error messages](../expert/generic-error-policy.md).

## `error` values

| Code | Status | Where | Meaning |
|---|---|---|---|
| `invalid_request` | 400 | Everywhere | Something is missing or malformed, including an unsupported `response_type`, or a missing CSRF token |
| `invalid_request` | 429 | `/token`, `/introspect` and others | Too many requests; see `Retry-After` |
| `invalid_client` | 401 | `/authorize`, `/token`, `/introspect` | Unknown client or wrong secret |
| `invalid_grant` | 400 | `/token` | Code or refresh token unknown, expired, used, or not for this client |
| `invalid_scope` | 400 | `/token` | A refresh asked for additional scopes |
| `unsupported_grant_type` | 400 | `/token` | Not `authorization_code` or `refresh_token` |
| `login_required` | Redirect | `/authorize` with `prompt=none` | The user has no session |
| `server_error` | 500 | Everywhere | See the logs |

Failed passkey requests also carry a `kind`; see
[Passkeys](../expert/webauthn.md). `/userinfo` answers `401` with plain text
and puts the code `invalid_token` in the `WWW-Authenticate` header.

These standard codes are never sent: `unauthorized_client`,
`unsupported_response_type`, `interaction_required`, `consent_required`,
`account_selection_required`.

The admin API uses its own words, for example `invalid_json`,
`plan_inactive` or `quota_exceeded:max_organizations`.

`POST /api/v1/anonymous/promote` uses these:

| Code | Status | Meaning |
|---|---|---|
| `invalid_json`, `invalid_email` | 400 | The body or the address is malformed |
| `handle_and_code_must_be_paired` | 400 | Send both for the second step, neither for the first |
| `invalid_or_expired_handle` | 400 | Start again with the first step |
| `email_mismatch` | 400 | The address differs from the one in the first step |
| `verification_failed` | 400 | Wrong code |
| `email_already_registered` | 400 | The address has an account; sign in to it instead |
| `not_anonymous` | 400, 401 | The trial user is already a normal user |
| `missing_bearer`, `unknown_token`, `token_expired`, `user_not_found` | 401 | No trial token was sent, or it can no longer be used |

## Status codes

| Status | When |
|---|---|
| `200` | Done. `/revoke` always answers this. A `/magic-link/verify` **form** with a wrong code also does, and shows the form again. |
| `201` | Created, in the admin API |
| `204` | Done, nothing to return |
| `302`, `303` | Continue at another address |
| `400` | Wrong request, or a missing or wrong CSRF token |
| `401` | Not signed in, wrong client secret, or an unknown or disabled admin token |
| `403` | The role or permission is not sufficient, or a sign-out request from another site |
| `404` | Does not exist. Also `/__dev/…` outside development mode. |
| `409` | Conflicts with something that exists, or a limit of the plan is reached |
| `429` | Too many requests |
| `500`, `503` | A fault in cesauth or its storage |

For faults on a server, see the [Runbook](../deployment/runbook.md); for a
local run, [Troubleshooting](../beginner/troubleshooting.md).
