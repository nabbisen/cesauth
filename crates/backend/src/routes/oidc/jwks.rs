//! `GET /jwks.json`.

use cesauth_cf::ports::repo::CloudflareSigningKeyRepository;
use cesauth_core::jwt::{Jwk, JwksDocument, decode_public_key, encode_public_key};
use cesauth_core::ports::repo::SigningKeyRepository;
use worker::{Request, Response, Result, RouteContext};


pub async fn jwks<D>(_req: Request, ctx: RouteContext<D>) -> Result<Response> {
    let repo   = CloudflareSigningKeyRepository::new(&ctx.env);
    let active = repo.list_active().await
        .map_err(|_| worker::Error::RustError("signing key lookup failed".into()))?;

    let keys: Vec<Jwk> = active
        .into_iter()
        .filter_map(|k| match decode_public_key(&k.public_key_b64) {
            Some(raw) => Some(Jwk::ed25519(k.kid, encode_public_key(&raw))),
            None      => {
                worker::console_warn!("jwks: malformed public_key_b64 for kid={}", k.kid);
                None
            }
        })
        .collect();

    let mut resp = Response::from_json(&JwksDocument { keys })?;
    let _ = resp.headers_mut().set("cache-control", "public, max-age=300");
    Ok(resp)
}
