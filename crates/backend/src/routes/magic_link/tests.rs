//! The CSRF exemption on these two routes rests on the media type.

/// A plain HTML form can send a content type that merely *contains*
/// `application/json`. Only `csrf::is_json_content_type`, which compares
/// the media type exactly (RFC 152 half D), may decide the exemption.
/// Its behaviour is tested in `csrf/tests.rs`; this pins its use here.
#[test]
fn json_is_decided_by_the_exact_media_type() {
    for (name, source) in [
        ("request.rs", include_str!("request.rs")),
        ("verify.rs",  include_str!("verify.rs")),
    ] {
        assert!(source.contains("csrf::is_json_content_type("),
            "{name} no longer asks csrf::is_json_content_type");
        assert!(!source.contains(r#"contains("application/json")"#),
            "{name} decides JSON by substring");
    }
}
