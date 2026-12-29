//! Token introspection per RFC 7662 (v0.38.0, ADR-014).
//!
//! `introspect_token` is the dispatch layer: given an opaque
//! token string and an optional `token_type_hint`, it determines
//! whether the token is currently active and what claims to
//! report. The actual checks delegate to the JWT signer (for
//! access tokens) or the refresh-token family store (for refresh
//! tokens).
//!
//! ## Hint vs fallback
//!
//! Per RFC 7662 §2.1, the AS MAY use the hint to optimize but is
//! not required to honor it. cesauth tries the hinted type
//! first; if that comes back negative (signature mismatch /
//! family-not-found), tries the other type before declaring the
//! token inactive. This matches the spec's "if it doesn't match,
//! try the other type" guidance.
//!
//! ## Privacy on the inactive path
//!
//! ALL inactive paths return `IntrospectionResponse::inactive()`.
//! The constructor is the only way to build a `false`-active
//! response, and it doesn't accept any other fields. This is
//! the RFC 7662 §2.2 MUST: an inactive response leaks nothing.
//!
//! ## No reuse detection
//!
//! Calling introspection with a retired jti just reports
//! inactive; the reuse-detection invariant only applies on the
//! `/token` rotation path. This is intentional — introspection
//! is a read-only API for resource servers; making it
//! side-effecting would let a malicious resource server revoke
//! families on demand.
//!
//! ## Audience handling (v0.50.3, RFC 009)
//!
//! `introspect_token` does NOT accept an `expected_aud`
//! parameter. Access tokens carry `aud = client.id`; the pre-
//! v0.50.3 handler passed `aud = issuer`, causing every valid
//! access-token introspection to return inactive. The fix:
//! `verify_for_introspect` (jwt/signer.rs) omits the aud
//! equality check; the per-client audience gate in the worker
//! handler (`apply_introspection_audience_gate`, ADR-014 §Q1)
//! is the canonical audience policy point.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use crate::types::{FamilyId, Jti};

use crate::error::{CoreError, CoreResult};
use crate::jwt::AccessTokenClaims;
use crate::jwt::signer::{extract_kid, verify_for_introspect};
use crate::oidc::introspect::{IntrospectInput, IntrospectionKey, IntrospectionResponse, TokenTypeHint};
use crate::ports::store::RefreshTokenFamilyStore;

/// Top-level introspection. Returns `IntrospectionResponse` —
/// success and "token is inactive" both flow through `Ok`. Only
/// genuine infrastructure errors (storage unreachable, etc.)
/// surface as `Err`.
///
/// **v0.50.3 (RFC 009)**: `expected_aud` parameter removed.
/// The verifier now accepts any well-formed `aud` value and
/// returns it in the response. The worker handler's audience
/// gate (`apply_introspection_audience_gate`) applies per-client
/// audience policy. See RFC 009 and ADR-014 §Q1 amendment.
///
/// `iss` is the expected issuer. `keys` is the active set of
/// signing keys (ADR-014 §Q4). Multiple keys can be present
/// during a signing-key rotation grace period; the access-token
/// path does kid-directed lookup with a try-each fallback.
pub async fn introspect_token<FS>(
    families:    &FS,
    keys:        &[IntrospectionKey<'_>],
    iss:         &str,
    leeway_secs: u64,
    input:       &IntrospectInput<'_>,
) -> CoreResult<IntrospectionResponse>
where
    FS: RefreshTokenFamilyStore,
{
    let order = match input.hint {
        Some(TokenTypeHint::AccessToken) | None
            => [TokenKind::Access, TokenKind::Refresh],
        Some(TokenTypeHint::RefreshToken)
            => [TokenKind::Refresh, TokenKind::Access],
    };

    for kind in order {
        let result = match kind {
            TokenKind::Access => {
                introspect_access(keys, iss, leeway_secs, input.now_unix, input.token).await
            }
            TokenKind::Refresh => {
                introspect_refresh(families, input.token, input.now_unix, &input.refresh_lifetime).await
            }
        };
        match result {
            Ok(Some(resp)) => return Ok(resp),
            Ok(None)       => continue,
            Err(e)         => return Err(e),
        }
    }

    Ok(IntrospectionResponse::inactive())
}

/// **v0.50.0** (ADR-014 §Q1) — apply per-client audience
/// scoping to an introspection response. The worker
/// handler calls this AFTER `introspect_token` returns,
/// before mapping the response onto the wire. Returns an
/// outcome that distinguishes "passed through" from
/// "denied by audience mismatch" so the handler can emit
/// a distinct audit event.
///
/// ## Why a separate function instead of folded into the orchestrator
///
/// The orchestrator (`introspect_token`) is pure-service —
/// it has no audit-write capability and no awareness of
/// the worker's audit dispatch. Folding the gate into it
/// would either (a) collapse the audience-denied case
/// into the regular `inactive()` path (operator can't
/// distinguish "regular inactive" from "audience denied"
/// via audit) or (b) require the orchestrator to take an
/// audit-write port (couples pure logic to I/O).
///
/// Pulling the gate into a separate function keeps the
/// orchestrator pure AND surfaces the gate-fired signal
/// to the handler for audit emission.
///
/// ## Wire-form invariant
///
/// On audience denial the returned response is
/// `IntrospectionResponse::inactive()` — bare
/// `{"active":false}`, no leakage. This preserves the
/// v0.38.0 token-existence side-channel discipline
/// (returning 403 here would let an attacker probe
/// whether a token exists for a different audience by
/// trying their own credentials).
///
/// ## No-op cases
///
/// Returns `IntrospectionGateOutcome::PassedThrough`
/// (preserving the input response) when:
///
/// - `requesting_client_audience` is `None` (the client
///   has unscoped permission; pre-v0.50.0 behavior — every
///   active token is reportable to it).
/// - `response.active` is false (already inactive — gate
///   has nothing to add).
/// - `response.aud` is `None` (defensive fallback for
///   refresh-token responses or future paths that produce
///   active responses without an `aud` claim — refresh
///   introspection is documented as out of scope for
///   v0.50.0's gate).
pub fn apply_introspection_audience_gate(
    response:                  IntrospectionResponse,
    requesting_client_audience: Option<&str>,
) -> IntrospectionGateOutcome {
    let Some(client_aud) = requesting_client_audience else {
        return IntrospectionGateOutcome::PassedThrough(response);
    };
    if !response.active {
        return IntrospectionGateOutcome::PassedThrough(response);
    }
    let Some(token_aud) = response.aud.as_deref() else {
        return IntrospectionGateOutcome::PassedThrough(response);
    };
    if token_aud == client_aud {
        return IntrospectionGateOutcome::PassedThrough(response);
    }
    // Mismatch. Surface the gate fired AND the original
    // values so the handler can log/audit them. The
    // returned response is bare `inactive()` — no leak.
    IntrospectionGateOutcome::AudienceDenied {
        response:                  IntrospectionResponse::inactive(),
        requesting_client_audience: client_aud.to_owned(),
        token_audience:             token_aud.to_owned(),
    }
}

/// Outcome of `apply_introspection_audience_gate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntrospectionGateOutcome {
    /// The gate did not fire (either the requesting
    /// client is unscoped, or the response is already
    /// inactive, or the response carries no `aud`, or
    /// the audiences match). The original response is
    /// returned untouched.
    PassedThrough(IntrospectionResponse),
    /// The gate fired: the requesting client's audience
    /// did not match the introspected token's audience.
    /// The response has been replaced with bare
    /// `inactive()`. The original audiences are
    /// surfaced for audit emission — they MUST NOT be
    /// rendered onto the wire response.
    AudienceDenied {
        response:                  IntrospectionResponse,
        requesting_client_audience: String,
        token_audience:             String,
    },
}

#[derive(Debug, Clone, Copy)]
enum TokenKind { Access, Refresh }

/// Verify an access-token JWT against the active key set.
///
/// **v0.41.0 — multi-key strategy**:
///
/// 1. Extract the JWT's `kid` header without verifying.
///    If present and the kid matches one of the active
///    keys, try that key first. The fast path: one
///    crypto verify call.
/// 2. Fall through to trying every active key in turn if
///    (a) no `kid` header is present, (b) the `kid`
///    doesn't match anything in the active set, or (c)
///    the kid-matched key fails to verify (defensive —
///    shouldn't happen against a legitimate token).
/// 3. Return `Some(active_response)` on the first key
///    that verifies. Return `None` (inactive) if every
///    key fails.
///
/// The kid in the JWT header is **untrusted at this
/// point** — we use it only as a hint for key selection;
/// the cryptographic check still runs against the chosen
/// key. An attacker who forges a kid pointing at a key
/// they don't control still has to produce a valid
/// signature with that key, which they can't.
///
/// Returns:
/// - `Ok(Some(resp))` if any key verifies.
/// - `Ok(None)` if every key fails (inactive).
/// - `Err(_)` for internal errors (none currently).
async fn introspect_access(
    keys:        &[IntrospectionKey<'_>],
    iss:         &str,
    leeway_secs: u64,
    now_unix:    i64,
    token:       &str,
) -> CoreResult<Option<IntrospectionResponse>> {
    if keys.is_empty() {
        // No active signing keys at all — the deployment
        // is misconfigured or in a transitional state.
        // Inactive is the right answer here; the
        // operator's signing-key bootstrap path will
        // surface the misconfiguration via other signals.
        return Ok(None);
    }

    // Try kid-directed lookup first.
    if let Some(presented_kid) = extract_kid(token) {
        if let Some(matched) = keys.iter().find(|k| k.kid == presented_kid) {
            if let Ok(claims) = verify_for_introspect::<AccessTokenClaims>(
                token, matched.public_key_raw, iss, leeway_secs, now_unix,
            ) {
                return Ok(Some(IntrospectionResponse::active_access(
                    claims.scope, claims.cid, claims.sub, claims.jti, claims.iat, claims.exp,
                    Some(claims.aud),
                )));
            }
            // kid-matched key failed verification. Fall
            // through to try-each. This is defensive —
            // a legitimate cesauth token's kid should
            // always match its signing key. A mismatch
            // here means either an attacker forged a
            // kid (and try-each will reject all keys),
            // or there's a deeper bug we want to surface
            // by trying every key.
        }
    }

    // Fall through: try each active key. Stop on first
    // successful verification.
    for k in keys {
        if let Ok(claims) = verify_for_introspect::<AccessTokenClaims>(
            token, k.public_key_raw, iss, leeway_secs, now_unix,
        ) {
            return Ok(Some(IntrospectionResponse::active_access(
                claims.scope, claims.cid, claims.sub, claims.jti, claims.iat, claims.exp,
                Some(claims.aud),
            )));
        }
    }
    Ok(None)
}

async fn introspect_refresh<FS>(
    families: &FS,
    token:    &str,
    now:      i64,
    lifetime: &crate::ports::store::RefreshLifetime,
) -> CoreResult<Option<IntrospectionResponse>>
where
    FS: RefreshTokenFamilyStore,
{
    use crate::oidc::introspect::{
        CesauthIntrospectionExt, FamilyClassification, RevokeReason,
    };

    let Some((family_id, presented_jti)) = decode_refresh_token(token) else {
        // Token didn't parse as a refresh token shape.
        // Don't surface x_cesauth — we have no signal to
        // give. Return None so the orchestrator falls
        // through to "inactive" terminal.
        return Ok(None);
    };

    let fam = families.peek(&family_id)
        .await
        .map_err(|_| CoreError::Internal)?;

    let Some(fam) = fam else {
        // **v0.46.0** — surface "unknown" classification.
        // Token decoded but the family doesn't exist.
        // Could be: never-issued (forged), already-swept,
        // wrong deployment. Conflated by design (privacy
        // — the introspecter shouldn't be able to
        // distinguish "never existed" from "swept" by
        // response shape).
        return Ok(Some(IntrospectionResponse::inactive_with_ext(
            CesauthIntrospectionExt {
                family_state:  Some(FamilyClassification::Unknown),
                revoked_at:    None,
                revoke_reason: None,
                current_jti:   None,
            },
        )));
    };

    // **RFC 139 §10.3** — expiry is its own classification, reported
    // read-only. Either the store already expired the family at a rotation
    // (`expired` is set, together with `revoked_at`), or nothing has rotated
    // it since a deadline passed — decided by core's one function. In the
    // second case nothing is written: introspection never mutates a family.
    // `revoked_at` is surfaced only when it is stored.
    let past_a_deadline = fam.revoked_at.is_none()
        && matches!(fam.lifetime(now, lifetime), crate::ports::store::Lifetime::Expired(_));
    if fam.expired.is_some() || past_a_deadline {
        return Ok(Some(IntrospectionResponse::inactive_with_ext(
            CesauthIntrospectionExt {
                family_state:  Some(FamilyClassification::Expired),
                revoked_at:    fam.revoked_at,
                revoke_reason: None,
                current_jti:   None,
            },
        )));
    }

    // **v0.46.0** — revoked-family path now surfaces
    // revocation metadata. Pre-v0.46.0 we returned a
    // bare `Ok(None)` for revoked families; the
    // introspecter could only see `active=false` with
    // no further context. Now they get
    // `family_state="revoked"` + revoked_at +
    // revoke_reason.
    if let Some(revoked_at) = fam.revoked_at {
        // Distinguish reuse-detected from explicit
        // revoke. v0.34.0's forensic fields make this
        // possible: a non-None `reused_jti` means the
        // family was killed by the rotation-reuse
        // defense (ADR-011 §Q1).
        let reason = if fam.reused_jti.is_some() {
            RevokeReason::ReuseDetected
        } else {
            RevokeReason::Explicit
        };
        return Ok(Some(IntrospectionResponse::inactive_with_ext(
            CesauthIntrospectionExt {
                family_state:  Some(FamilyClassification::Revoked),
                revoked_at:    Some(revoked_at),
                revoke_reason: Some(reason),
                current_jti:   None,
            },
        )));
    }

    if fam.current_jti != presented_jti {
        // Either the presented jti was in the family's
        // history (retired) or it never matched
        // (malformed-but-decoded, or wrong family).
        // **v0.46.0** — distinguish these two:
        // `retired_jtis.contains(&presented_jti)` is a
        // strong signal the introspecter has a stale-
        // but-once-valid token; absence is a weak signal
        // that the token was forged or wildly stale.
        //
        // The current_jti is surfaced ONLY for the
        // retired path — gives the resource server
        // enough context to know "the user has a
        // newer token" without revealing it for the
        // forged-jti path (where the introspecter
        // shouldn't learn anything about the family's
        // internals).
        let (classification, current_jti_field) = if fam.retired_jtis.contains(&presented_jti) {
            (FamilyClassification::Retired, Some(fam.current_jti.to_string()))
        } else {
            // Mismatch with no retired-jti membership.
            // Treat as Unknown — same conflation as the
            // no-family case. Otherwise an attacker
            // submitting a guessed jti could distinguish
            // "this family exists but you don't know its
            // current jti" from "this family doesn't
            // exist", which leaks family-id existence.
            (FamilyClassification::Unknown, None)
        };
        return Ok(Some(IntrospectionResponse::inactive_with_ext(
            CesauthIntrospectionExt {
                family_state:  Some(classification),
                revoked_at:    None,
                revoke_reason: None,
                current_jti:   current_jti_field,
            },
        )));
    }

    // Active refresh token. Use the v0.46.0 ext-aware
    // constructor so the introspecter sees
    // `family_state="current"` consistently with the
    // inactive responses.
    Ok(Some(IntrospectionResponse::active_refresh_with_ext(
        fam.scopes.join(" "),
        fam.client_id.to_string(),
        fam.user_id.to_string(),
        presented_jti.to_string(),
        fam.created_at,
        // RFC 139 §9.4: the family's earlier deadline under the current
        // policy — never a value the (unsigned) token carries.
        fam.deadline(lifetime),
    )))
}

/// Decode the wire format used by `service::token::encode_refresh`
/// without fate-sharing on the rotation path. The authoritative
/// decoder lives there; this is a duplicate of the read-side
/// to keep introspection independent.
fn decode_refresh_token(token: &str) -> Option<(FamilyId, Jti)> {
    let bytes = URL_SAFE_NO_PAD.decode(token.as_bytes()).ok()?;
    let s = std::str::from_utf8(&bytes).ok()?;
    // Exactly two parts (RFC 139 §9.4). A third part — the removed unsigned
    // expiry, or anything else — means this is not a refresh token.
    let parts: Vec<&str> = s.split('.').collect();
    let [family_id, jti] = parts.as_slice() else { return None };
    Some((FamilyId::from_storage((*family_id).to_owned()), Jti::from_storage((*jti).to_owned())))
}

#[cfg(test)]
mod tests;

// =====================================================================
// v0.43.0 — Per-client introspection rate limit (ADR-014 §Q2)
// =====================================================================

/// Decision returned by [`check_introspection_rate_limit`].
/// Allowed-hits proceed to `introspect_token`; denied-hits
/// surface as HTTP 429 from the worker handler with
/// `Retry-After` set from `retry_after_secs`.
#[derive(Debug, PartialEq, Eq)]
pub enum IntrospectionRateLimitDecision {
    /// Hit is under the limit. Caller proceeds to
    /// introspect_token.
    Allowed,
    /// Hit exceeded the limit; caller should return 429
    /// with `Retry-After: <retry_after_secs>` and
    /// emit an `IntrospectionRateLimited` audit event.
    Denied { retry_after_secs: i64 },
}

/// Per-client introspection rate limit. Mirrors the
/// v0.37.0 `/token` rate limit pattern (ADR-011 §Q1)
/// but with a different bucket-key namespace.
///
/// **Bucket key shape**: `introspect:<client_id>` —
/// the authenticated client_id is the natural rate-
/// limit unit. RFC 7662 introspection requires
/// authentication, so we always have a stable
/// identifier to limit against. Per-client limits
/// also mean one chatty resource server doesn't
/// affect others, and a misconfigured RP that
/// accidentally polls in tight loop is contained.
///
/// **threshold = 0** disables the gate. Operators
/// who don't want a rate limit at this layer (because
/// they have one upstream at a load balancer, or
/// because their resource servers legitimately need
/// extreme rates) can opt out without code change.
///
/// This function is intentionally separate from
/// `introspect_token` itself: the rate limit needs
/// the **authenticated** `client_id` as the bucket
/// key, and that identity isn't (and shouldn't be)
/// passed to `introspect_token` — introspection only
/// cares about claims in the token, not who's
/// asking. Calling order in the worker:
///
/// 1. Verify `client_secret_basic` / `client_secret_post`.
/// 2. Call `check_introspection_rate_limit` with the
///    authenticated `client_id`. If denied, return
///    429 + emit audit. If allowed, continue.
/// 3. Call `introspect_token`.
pub async fn check_introspection_rate_limit<RL>(
    rates:                 &RL,
    authenticated_client_id: &str,
    now_unix:              i64,
    window_secs:           i64,
    threshold:             u32,
) -> CoreResult<IntrospectionRateLimitDecision>
where
    RL: crate::ports::store::RateLimitStore,
{
    if threshold == 0 {
        // Operator opt-out. The auth-required gate at
        // the endpoint layer still applies, so this
        // disables only the rapid-poll defense.
        return Ok(IntrospectionRateLimitDecision::Allowed);
    }

    let bucket = format!("introspect:{authenticated_client_id}");
    let dec = rates.hit(
        &bucket,
        now_unix,
        window_secs,
        threshold,
        threshold,  // escalate at the same threshold;
                    // Turnstile escalation isn't relevant
                    // for resource-server-typed traffic.
    )
    .await
    .map_err(|_| CoreError::Internal)?;

    if dec.allowed {
        Ok(IntrospectionRateLimitDecision::Allowed)
    } else {
        Ok(IntrospectionRateLimitDecision::Denied {
            retry_after_secs: dec.resets_in,
        })
    }
}
