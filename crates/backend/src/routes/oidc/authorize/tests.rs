use super::*;

#[test]
fn the_code_goes_out_as_stored() {
    let code = "3f2b9a1c-6d4e-4f8a-9b0c-1d2e3f405162";
    assert_eq!(
        build_redirect("https://app.example/cb", code, None),
        format!("https://app.example/cb?code={code}"),
    );
}

#[test]
fn state_is_encoded_and_an_existing_query_is_kept() {
    assert_eq!(
        build_redirect("https://app.example/cb?x=1", "c", Some("a b&c=ABCxyz-._~0")),
        "https://app.example/cb?x=1&code=c&state=a%20b%26c%3DABCxyz-._~0",
    );
}
