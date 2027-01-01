/// **RFC 011 (v0.50.3)** — no duplicate `(method, path)` tuples in
/// the route registration block. The second `/me/security/sessions`
/// block was merge-conflict residue from v0.35.0 and was removed;
/// this test prevents it (or any future duplicate) from re-appearing.
/// `workers-rs` router's "last wins" semantics mean a duplicate is
/// silent in production until someone modifies one copy and not the
/// other — a genuine regression trap.
#[test]
fn no_duplicate_route_registrations() {
    let src = include_str!("lib.rs");
    // Extract (method, path) pairs from `.METHOD_async("PATH"` patterns.
    let mut seen: std::collections::HashMap<String, Vec<usize>> = Default::default();
    for (idx, line) in src.lines().enumerate() {
        let line = line.trim();
        // Match `.get_async(`, `.post_async(`, `.put_async(`, `.delete_async(`
        for method in &["get_async", "post_async", "put_async", "delete_async"] {
            let needle = format!(".{method}(\"");
            if let Some(pos) = line.find(&needle) {
                let rest = &line[pos + needle.len()..];
                if let Some(end) = rest.find('"') {
                    let path = &rest[..end];
                    let key = format!("{method}:{path}");
                    seen.entry(key).or_default().push(idx + 1);
                }
            }
        }
    }
    let dupes: Vec<String> = seen
        .into_iter()
        .filter(|(_, lines)| lines.len() > 1)
        .map(|(key, lines)| format!("{key} (lines: {lines:?})"))
        .collect();
    assert!(
        dupes.is_empty(),
        "Duplicate route registrations found in lib.rs (RFC 011):\n{}",
        dupes.join("\n")
    );
}
