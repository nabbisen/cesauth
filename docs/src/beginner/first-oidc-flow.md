# Your first OIDC flow with curl

You will sign in as a user, get tokens for the application you registered,
renew them, and revoke them.

Keep `wrangler dev` running from the [previous chapter](./first-local-run.md),
and run everything here in **one** second terminal, because the steps share
variables.

```sh
B=http://localhost:8787
CB=http://localhost:8787/callback
```

## Step 1: Sign in

Ask for a sign-in code:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST "$B/magic-link/request" \
  -H 'Content-Type: application/json' -d '{"email":"bob@example.com"}'
```

This prints `200`. In production the code is mailed. In development mode,
look at the terminal where `wrangler dev` runs:

```text
[magic_link dev] recipient=bob@example.com handle=… code=… reason=…
```

Copy both values:

```sh
HANDLE=paste-the-handle
CODE=paste-the-code
```

Then hand them in. You have ten minutes:

```sh
curl -s -c user.jar -o /dev/null -w '%{http_code} %{redirect_url}\n' \
  -X POST "$B/magic-link/verify" -H 'Content-Type: application/json' \
  -d "{\"handle\":\"$HANDLE\",\"code\":\"$CODE\"}"
```

`302 http://localhost:8787/me/security` means that Bob is signed in. The
account was created automatically. The session cookie is now in `user.jar`.

## Step 2: Prepare PKCE

The application makes up a secret, the *verifier*, and first sends only its
hash, the *challenge*. That way a stolen code is useless to others.

```sh
VERIFIER=$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -binary -sha256 \
  | base64 | tr '+/' '-_' | tr -d '=\n')
```

## Step 3: Get a code

An application would send Bob's browser to this address:

```sh
LOCATION=$(curl -s -b user.jar -o /dev/null -w '%{redirect_url}' -G "$B/authorize" \
  --data-urlencode response_type=code \
  --data-urlencode client_id=demo-cli \
  --data-urlencode "redirect_uri=$CB" \
  --data-urlencode 'scope=openid profile email offline_access' \
  --data-urlencode state=abc123 \
  --data-urlencode nonce=xyz789 \
  --data-urlencode "code_challenge=$CHALLENGE" \
  --data-urlencode code_challenge_method=S256)
echo "$LOCATION"
```

Because Bob has a session, cesauth sends him straight back to the
application with a code: `http://localhost:8787/callback?code=…&state=abc123`.
Without a session, it would have sent him to `/login`.

```sh
AUTH_CODE=$(printf %s "$LOCATION" | sed -E 's/.*[?&]code=([^&]+).*/\1/')
```

An application must check here that `state` is what it sent.

> **Signing in at this point does not work yet.** If the user has no session
> and signs in during the flow, the code they get is refused in step 4. See
> [Known limitations](../known-limitations.md#signing-in). That is why this
> chapter signs in first.

## Step 4: Exchange the code for tokens

The code is valid for one minute and only once:

```sh
curl -s -X POST "$B/token" \
  --data-urlencode grant_type=authorization_code \
  --data-urlencode "code=$AUTH_CODE" \
  --data-urlencode "redirect_uri=$CB" \
  --data-urlencode client_id=demo-cli \
  --data-urlencode "code_verifier=$VERIFIER" | tee tokens.json | jq .
```

You get an `access_token`, an `id_token` and a `refresh_token`. If you see
`invalid_grant`, too much time has passed: repeat step 3.

## Step 5: Look inside

```sh
claims() { jq -r ".$1" tokens.json | jq -R 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d | fromjson'; }
claims id_token
claims access_token
```

The ID token tells the application who signed in: `sub` is the user's id,
and `nonce` must be what it sent. The access token is for calling APIs.

An application must also check the signatures. Every OIDC library does this,
using the keys from `/jwks.json`.

## Step 6: Renew the tokens

```sh
OLD=$(jq -r .refresh_token tokens.json)
refresh() { curl -s -X POST "$B/token" --data-urlencode grant_type=refresh_token \
  --data-urlencode "refresh_token=$1" --data-urlencode client_id=demo-cli; }

refresh "$OLD" > tokens2.json
jq 'keys' tokens2.json
```

Each refresh token works **once** and is replaced by a new one. Now act like
a thief who has copied the old one:

```sh
refresh "$OLD"                                    # {"error":"invalid_grant"}
refresh "$(jq -r .refresh_token tokens2.json)"    # {"error":"invalid_grant"}
```

The new token has stopped working as well. cesauth cannot know which of the
two callers is the thief, so it ends the whole chain, and the user has to
sign in again. [Tokens](../expert/oidc-tokens.md) explains this.

## Step 7: Sign out of the application

Repeat steps 2 to 4 for fresh tokens, then revoke them:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST "$B/revoke" \
  --data-urlencode "token=$(jq -r .refresh_token tokens.json)" \
  --data-urlencode client_id=demo-cli
```

The answer is always `200`, so that nobody can use it to test tokens. The
refresh token no longer works; the access token expires by itself within ten
minutes.

## Clean up

```sh
rm -f user.jar admin.jar tokens.json tokens2.json
```

## Next

- [Inspecting state](./inspecting-state.md): see what you just caused
- [Integrating an application](../integrating.md): the same for a real one
