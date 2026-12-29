//! JWT issuance and verification (Ed25519 / EdDSA).
//!
//! Per spec §6:
//! * Signature alg is `EdDSA` only. We will not accept `HS256`/`RS256`
//!   tokens even if they validate, because that widens the attack
//!   surface for alg confusion (RFC 8725 §3.1).
//! * The private key lives in Workers Secrets and is loaded into
//!   [`signer::JwtSigner`] at startup.
//! * Public keys are published via `/jwks.json` (see `claims::Jwk`) and
//!   read by [`public_key`].

pub mod claims;
pub mod public_key;
pub mod signer;

pub use claims::{AccessTokenClaims, IdTokenClaims, Jwk, JwksDocument};
pub use public_key::{decode_public_key, encode_public_key};
pub use signer::{JwtSigner, verify_for_introspect};

#[cfg(test)]
mod proptests;
#[cfg(test)]
mod rfc8032_vectors;
