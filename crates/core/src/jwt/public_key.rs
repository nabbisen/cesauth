//! Registered public keys (`jwt_signing_keys.public_key`).
//!
//! One place reads them, so that `/userinfo`, `/introspect` and `/jwks.json`
//! cannot disagree about what is registered.

use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD}},
};

const ANY_PADDING: GeneralPurposeConfig =
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
const URL_SAFE: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, ANY_PADDING);
const STANDARD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, ANY_PADDING);

/// Decode a registered Ed25519 public key.
///
/// The documented form is base64url without padding, which is what a JWK `x`
/// holds. Standard base64 is accepted too. `None` unless the result is
/// exactly 32 bytes.
pub fn decode_public_key(registered: &str) -> Option<[u8; 32]> {
    URL_SAFE.decode(registered)
        .or_else(|_| STANDARD.decode(registered))
        .ok()?
        .try_into()
        .ok()
}

/// The form `/jwks.json` publishes: base64url without padding (RFC 8037 §2).
pub fn encode_public_key(raw: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(raw)
}

#[cfg(test)]
mod tests;
