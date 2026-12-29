# Custom domains & DNS

Tokens carry the issuer URL, and every client compares it byte for byte.
Passkeys are bound to the hostname. Choose the hostname once, before the
first client or passkey exists; changing it later breaks both.

## Use a Custom Domain, not a Route

Cloudflare can attach a hostname to a Worker as a **Custom Domain** or as
a **Route**. Use a Custom Domain. cesauth expects to own its whole
hostname and serves from `/`, and Cloudflare then manages the DNS record
and the certificate for you.

## Attach it

1. Deploy the Worker once.
2. In the dashboard, open the Worker → **Settings** → **Domains & Routes**
   → **Add** → **Custom Domain**, and enter `auth.example.com`.

The zone must be on the same Cloudflare account. **Do not create a DNS
record first**: Cloudflare creates it, and refuses a hostname that already
has a `CNAME`. If one exists, delete it.

The certificate takes a few minutes. Until then the hostname returns a TLS
error. Then:

```sh
curl -sS -o /dev/null -w '%{http_code}\n' https://auth.example.com/
# 200: the sign-in page
```

## Match the configuration

```toml
ISSUER             = "https://auth.example.com"
WEBAUTHN_RP_ID     = "auth.example.com"
WEBAUTHN_RP_ORIGIN = "https://auth.example.com"
```

`ISSUER` includes `https://`, has no trailing slash and no path.

`WEBAUTHN_RP_ID` is a bare hostname. It may also be a parent domain, such
as `example.com`, if passkeys must work on several subdomains. Be aware
that every subdomain can then ask for those passkeys, and that cesauth's
[Turnstile](../expert/turnstile.md) check compares hostnames against this
value.

Deploy, then confirm:

```sh
curl -sS https://auth.example.com/.well-known/openid-configuration | jq -r .issuer
```

## Common mistakes

**Going live on the `workers.dev` hostname.** It works for a trial, but
moving to your own hostname later invalidates every token and passkey
issued before.

**A trailing slash in `ISSUER`.** `https://auth.example.com/` and
`https://auth.example.com` are different issuers.

**Changing `ISSUER` alone.** Passkeys fail when `WEBAUTHN_RP_ORIGIN` is not
the origin the browser is on. Change the three values together.

## One hostname for all tenants

A deployment serves one hostname. Tenants are separated by path
(`/admin/t/<slug>/…`) and by data, not by DNS. Tokens carry **no tenant
claim**, so an application cannot read the tenant from a token. For
isolation by hostname, run one deployment per tenant.

## Other DNS records

cesauth receives no mail, so it needs no `MX`. Your mail provider will ask
for SPF, DKIM and DMARC records on the sending domain. If the zone has
`CAA` records, allow the certificate authorities Cloudflare uses.
