# OAuth 2.0 and OpenID Connect

cesauth is an OAuth 2.0 authorization server that also issues OpenID
Connect ID tokens. This page says what it implements. If you are connecting
an application, start with [Integrating an application](../integrating.md)
instead.

- [Authorization Code + PKCE](./oidc-authorization.md)
- [Tokens and refresh rotation](./oidc-tokens.md)
- [`prompt` and `max_age`](./oidc-prompt-max-age.md)

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/.well-known/openid-configuration` | Discovery document |
| GET | `/jwks.json` | Public signing keys |
| GET | `/authorize` | Starts a sign-in |
| POST | `/token` | Exchanges a code, or rotates a refresh token |
| GET, POST | `/userinfo` | Claims about the user |
| POST | `/introspect` | Reports whether a token is active (RFC 7662) |
| POST | `/revoke` | Revokes a refresh token (RFC 7009) |

## What is supported

| Topic | Supported | Not supported |
|---|---|---|
| Flow | Authorization Code | Implicit, hybrid, device, client credentials |
| PKCE | `S256` | `plain` |
| Response mode | Query string | `fragment`, `form_post` |
| Client authentication | `none`, `client_secret_basic`, `client_secret_post` | Private key JWT, mutual TLS |
| Signing | EdDSA with Ed25519 | RS256, ES256 |
| `prompt` | `none`, `login` | `consent`, `select_account` |
| Scopes | `openid`, `profile`, `email`, `offline_access` | Custom scopes have no effect of their own |

Some client libraries do not enable EdDSA by default. Check yours before
you plan an integration.

There is no dynamic client registration, no request objects, and no
federation with other identity providers. cesauth does not speak SAML.

## ID tokens

`/token` returns an ID token when the granted scope contains `openid`, both
when a code is exchanged and when a refresh token is rotated. The reasoning
is in [ADR-008](./adr/008-id-token-issuance.md).

## Signing keys

Tokens are signed with the `JWT_SIGNING_KEY` secret, and carry the key id
from the `JWT_KID` variable. `/jwks.json` lists every row of the
`jwt_signing_keys` table, leaving out one that is not a 32-byte key. Register
keys as base64url without padding; standard base64 is read too, and
`/jwks.json` publishes base64url either way. The two are not linked
automatically: replacing a
key is a [manual procedure](../deployment/secrets.md#jwt-signing-key).
