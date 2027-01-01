use super::*;

/// **RFC 152 half A/half B.** This is defence in depth on top of the
/// double-submit `csrf::verify` now standing in front of 34 of 36
/// `POST` routes under `/admin/t/*` and `/admin/tenancy/*` (half B
/// stage 1) — not the entire defence any more. Assert every attribute
/// by name, not just that a cookie is set, so a future edit that drops
/// or weakens one of them fails here instead of silently reopening
/// every one of those routes to cross-site forgery alongside whatever
/// else it broke.
#[test]
fn admin_cookie_carries_the_real_csrf_control() {
    let cookie = admin_cookie_header("tok_abc123", 43_200);

    assert!(cookie.starts_with("__Host-cesauth_admin="),
        "the __Host- prefix is what guarantees Secure + Path=/ + no \
         Domain are enforced by the browser itself, not just claimed \
         here: {cookie}");
    assert!(cookie.contains("SameSite=Strict"),
        "SameSite=Strict is defence in depth for every admin POST \
         route (RFC 152) on top of the double-submit csrf::verify \
         check -- relaxing this to Lax for any reason still reopens \
         that layer to cross-site forgery: {cookie}");
    assert!(cookie.contains("Secure"), "{cookie}");
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("Path=/"), "{cookie}");
}

/// The token and TTL are not hardcoded into the string by accident —
/// pin that both actually reach the output, so a refactor can't
/// silently stop threading one through.
#[test]
fn admin_cookie_carries_the_token_and_ttl() {
    let cookie = admin_cookie_header("tok_xyz789", 999);
    assert!(cookie.contains("tok_xyz789"), "{cookie}");
    assert!(cookie.contains("Max-Age=999"), "{cookie}");
}

/// RFC 152 half B stage 2's whole point: a page that sets a cookie
/// without naming whose it is would pass a CSRF test and fail the
/// point. The operator's name AND role must be visible, not just
/// present somewhere in a hidden field.
#[test]
fn confirm_page_names_the_identity_being_assumed() {
    let html = confirm_page(Some("ops-rotation"), Some(Role::Operations), "tok-1", "csrf-1");
    assert!(html.contains("ops-rotation"),
        "the token's label must be visible to the operator: {html}");
    assert!(html.contains("Operations admin"),
        "the role must be visible to the operator: {html}");
}

#[test]
fn confirm_page_falls_back_when_the_token_has_no_label() {
    let html = confirm_page(None, Some(Role::Super), "tok-1", "csrf-1");
    assert!(html.contains("(no label)"));
    assert!(html.contains("Super admin"));
}

#[test]
fn a_tenant_users_token_is_not_said_to_open_the_operator_console() {
    let html = confirm_page(Some("acme-admin"), None, "tok-1", "csrf-1");
    assert!(html.contains("acme-admin"));
    assert!(html.contains("テナント管理画面"));
    assert!(!html.contains("オペレーターコンソール"), "{html}");
}

/// The hidden `token` and `csrf` fields are what `POST /admin/login`
/// reads. Pin both are actually present, not just that the page
/// mentions the values somewhere.
#[test]
fn confirm_page_carries_the_bearer_and_csrf_as_hidden_fields() {
    let html = confirm_page(Some("x"), Some(Role::ReadOnly), "the-bearer-token", "the-csrf-token");
    assert!(html.contains(r#"name="token" value="the-bearer-token""#));
    assert!(html.contains(r#"name="csrf" value="the-csrf-token""#));
    assert!(html.contains(r#"action="/admin/login""#));
    assert!(html.contains(r#"method="POST""#));
}

/// RFC 108 escape contract — all four interpolated values. `name` is
/// operator-supplied (the token's label) and `token` is the bearer
/// itself; neither is under this function's control.
#[test]
fn confirm_page_escapes_the_operator_supplied_label() {
    let html = confirm_page(
        Some(r#"evil" onmouseover="alert(1)"#), Some(Role::Operations), "tok-1", "csrf-1",
    );
    assert!(!html.contains(r#"evil" onmouseover"#),
        "the raw quote must not survive into the attribute or text: {html}");
    assert!(html.contains("&quot;"));
}

#[test]
fn confirm_page_escapes_the_token_and_csrf_fields() {
    let html = confirm_page(
        Some("x"), Some(Role::ReadOnly),
        r#"tok"><script>alert(1)</script>"#,
        r#"csrf"><script>alert(2)</script>"#,
    );
    assert!(!html.contains("<script>"), "{html}");
    assert!(html.contains("&lt;script&gt;"));
}
