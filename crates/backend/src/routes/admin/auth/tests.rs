//! Which door each admin route uses.
//!
//! These read the source. A handler that never reaches a gate looks the
//! same to the compiler as one that does, and the handlers take
//! `worker::Request`, which cannot be built in a host test.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Calls that end in `resolve_system_admin`. `each_helper_reaches_the_gate`
/// checks that the helpers in this list still do.
const SYSTEM_GATES: &[&str] = &[
    "auth::resolve_system_admin(",
    "auth::resolve_system_admin_header_only(",
    "require_system_admin!(",
    "operator_json_api::shell(",
    "operator_json_api::resolve_admin(",
    "require_manage(",
    "require_view(",
    "require_token_mint(",
    "require(AdminAction::",
];

/// Routes under `/admin` or `/api/v1` that are not system-admin routes.
const NOT_SYSTEM_ROUTES: &[(&str, &str)] = &[
    // Both kinds of token sign in here; each is sent to its own area.
    ("get",  "/admin/login"),
    ("post", "/admin/login"),
    // Anonymous trial: no admin token at all.
    ("post", "/api/v1/anonymous/begin"),
    ("post", "/api/v1/anonymous/promote"),
];

struct Route {
    method:  &'static str,
    path:    String,
    /// `routes::a::b::function`, split.
    handler: Vec<String>,
}

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// A source file without its comment lines, so that a gate named in a
/// comment does not count as a call.
fn code(rel: &str) -> String {
    let path = src_dir().join(rel);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn registered_routes() -> Vec<Route> {
    let lib = code("lib.rs");
    let router = lib.split("#[cfg(test)]").next().unwrap();

    let mut starts: Vec<(usize, &'static str)> = Vec::new();
    for method in ["get", "post", "put", "patch", "delete"] {
        let needle = format!(".{method}_async");
        starts.extend(router.match_indices(&needle).map(|(i, _)| (i, method)));
    }
    starts.sort();

    let mut routes = Vec::new();
    for (n, (start, method)) in starts.iter().enumerate() {
        let end = starts.get(n + 1).map_or(router.len(), |next| next.0);
        let chunk = &router[*start..end];
        let path = chunk.split('"').nth(1)
            .unwrap_or_else(|| panic!("no path in registration: {chunk}"));
        let handler = chunk.find("routes::")
            .map(|i| &chunk[i..])
            .unwrap_or_else(|| panic!("no handler for {method} {path}"));
        let handler: String = handler.chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':')
            .collect();
        routes.push(Route {
            method,
            path:    path.to_owned(),
            handler: handler.split("::").map(str::to_owned).collect(),
        });
    }
    routes
}

/// The text of the top-level function `name`, up to its closing brace.
fn function_body(source: &str, name: &str) -> Option<String> {
    let mut lines = source.lines();
    let first = lines.by_ref().find(|l| {
        let top_level = ["pub ", "pub(crate) ", "async ", "fn "]
            .iter().any(|p| l.starts_with(p));
        top_level
            && (l.contains(&format!("fn {name}(")) || l.contains(&format!("fn {name}<")))
    })?;
    let mut body = vec![first];
    for line in lines {
        body.push(line);
        if line == "}" {
            return Some(body.join("\n"));
        }
    }
    None
}

/// The file and body behind a handler path, following one `pub use`.
fn handler_body(handler: &[String]) -> (String, String) {
    let (name, modules) = handler.split_last().expect("empty handler path");
    let mut file = format!("{}.rs", modules.join("/"));
    let source = code(&file);
    if let Some(body) = function_body(&source, name) {
        return (file, body);
    }
    let submodule = source.lines()
        .filter_map(|l| l.strip_prefix("pub use "))
        .find(|l| l.contains(name.as_str()))
        .and_then(|l| l.split("::").next())
        .unwrap_or_else(|| panic!("{name} not found in {file}"));
    file = format!("{}/{submodule}.rs", modules.join("/"));
    let body = function_body(&code(&file), name)
        .unwrap_or_else(|| panic!("{name} not found in {file}"));
    (file, body)
}

fn admin_routes() -> Vec<Route> {
    registered_routes().into_iter()
        .filter(|r| r.path.starts_with("/admin") || r.path.starts_with("/api/v1"))
        .collect()
}

#[test]
fn every_system_admin_route_refuses_a_tenant_token() {
    let admin = admin_routes();
    for (method, path) in NOT_SYSTEM_ROUTES {
        assert!(admin.iter().any(|r| r.method == *method && r.path == *path),
            "exemption names no registered route: {method} {path}");
    }

    let system: Vec<&Route> = admin.iter()
        .filter(|r| !r.path.starts_with("/admin/t/"))
        .filter(|r| !NOT_SYSTEM_ROUTES.contains(&(r.method, r.path.as_str())))
        .collect();
    assert!(!system.is_empty(), "no system-admin routes found: the scan is broken");

    let open: Vec<String> = system.iter()
        .filter(|r| {
            let (_, body) = handler_body(&r.handler);
            !SYSTEM_GATES.iter().any(|g| body.contains(g))
                || body.contains("resolve_any_admin")
        })
        .map(|r| format!("{} {}", r.method, r.path))
        .collect();
    assert!(open.is_empty(),
        "these routes do not end in resolve_system_admin:\n{}", open.join("\n"));
}

#[test]
fn each_helper_reaches_the_gate() {
    for (file, function, call) in [
        ("routes/admin/operator_json_api.rs", "resolve_admin", "auth::resolve_system_admin("),
        ("routes/admin/operator_json_api.rs", "shell", "resolve_admin("),
        ("routes/admin/tenancy_console/forms/common.rs", "require_manage", "require(req, env, AdminAction::ManageTenancy)"),
        ("routes/admin/tenancy_console/forms/common.rs", "require_view", "require(req, env, AdminAction::ViewTenancy)"),
        ("routes/admin/tenancy_console/forms/common.rs", "require", "auth::resolve_system_admin("),
        ("routes/admin/tenancy_console/forms/common.rs", "require", "auth::ensure_role_allows(&principal, action)"),
        ("routes/admin/tenancy_console/forms/token_mint.rs", "require_token_mint", "auth::resolve_system_admin("),
        ("routes/api_v1/auth.rs", "require", "auth::resolve_system_admin("),
        ("routes/admin/auth.rs", "resolve_system_admin", "system_only("),
        ("routes/admin/auth.rs", "resolve_system_admin_header_only", "system_only("),
        ("routes/admin/auth.rs", "system_only", "principal.is_system_admin()"),
    ] {
        let body = function_body(&code(file), function)
            .unwrap_or_else(|| panic!("{function} not found in {file}"));
        assert!(body.contains(call), "{file}: {function} no longer calls {call}");
    }
    let auth = code("routes/admin/auth.rs");
    let macro_at = auth.find("macro_rules! require_system_admin").expect("macro");
    let macro_end = auth[macro_at..].find("\n}").expect("macro end") + macro_at;
    assert!(auth[macro_at..macro_end].contains("auth::resolve_system_admin("));
}

/// `resolve_any_admin` accepts a tenant user's token. Only the files that
/// serve `/admin/t/` may call it.
#[test]
fn only_the_tenant_area_accepts_a_tenant_token() {
    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    rust_files(&src_dir(), &mut files);

    let callers: Vec<String> = files.iter()
        .map(|p| p.strip_prefix(src_dir()).unwrap().to_string_lossy().into_owned())
        .filter(|rel| !rel.ends_with("tests.rs"))
        .filter(|rel| code(rel).contains("resolve_any_admin("))
        .collect();
    assert!(!callers.is_empty(), "no caller found: the scan is broken");

    let stray: Vec<&String> = callers.iter()
        .filter(|rel| !(rel.starts_with("routes/admin/tenant_admin/")
            || ["routes/admin/auth.rs", "routes/invitations.rs", "routes/deletions.rs"]
                .contains(&rel.as_str())))
        .collect();
    assert!(stray.is_empty(), "resolve_any_admin used outside the tenant area: {stray:?}");
}

/// RFC 189 §3.2. Every role may view today, so no request can tell these
/// routes from ones that only check who the caller is.
#[test]
fn every_route_that_returns_tenancy_data_checks_view_tenancy() {
    let reads = [
        "/admin/tenancy.json",
        "/admin/tenancy/tenants.json",
        "/admin/tenancy/tenants/:tid/detail.json",
        "/admin/tenancy/tenants/:tid/organizations.json",
        "/admin/tenancy/tenants/:tid/groups.json",
        "/admin/tenancy/tenants/:tid/members.json",
        "/admin/tenancy/tenants/:tid/subscription/history",
        "/admin/tenancy/organizations/:oid",
        "/admin/tenancy/users/:uid/role_assignments",
    ];
    let routes = registered_routes();
    for path in reads {
        let route = routes.iter().find(|r| r.method == "get" && r.path == path)
            .unwrap_or_else(|| panic!("no registered route: get {path}"));
        let (file, body) = handler_body(&route.handler);
        assert!(body.contains("require_view("), "{file}: get {path} does not call require_view");
    }
}

/// Whether `name` in `source`, directly or through functions of the same
/// file, calls `gate::check_action`.
fn checks_an_action(source: &str, name: &str, seen: &mut HashSet<String>) -> bool {
    if !seen.insert(name.to_owned()) {
        return false;
    }
    let body = function_body(source, name)
        .unwrap_or_else(|| panic!("{name} not found"));
    if let Some(check) = body.find("gate::check_action(") {
        // The permission is checked before the submitted form is read.
        let form = ["form_data()", "parse_form("]
            .iter().filter_map(|p| body.find(p)).min();
        return form.is_none_or(|read| check < read);
    }

    let called = source.lines()
        .filter_map(|l| {
            let at = l.find("fn ")?;
            if l.starts_with(' ') { return None; }
            let rest = &l[at + 3..];
            Some(rest[..rest.find(['(', '<'])?].to_owned())
        })
        .filter(|f| f != name)
        .filter(|f| {
            body.match_indices(&format!("{f}(")).any(|(i, _)| {
                !body[..i].ends_with(|c: char| c.is_alphanumeric() || "_.:".contains(c))
            })
        })
        .collect::<Vec<_>>();
    called.iter().any(|f| checks_an_action(source, f, seen))
}

#[test]
fn every_tenant_route_that_changes_something_checks_a_permission() {
    let changing: Vec<Route> = admin_routes().into_iter()
        .filter(|r| r.path.starts_with("/admin/t/") && r.method != "get")
        .collect();
    assert!(!changing.is_empty(), "no tenant mutation routes found: the scan is broken");

    let unchecked: Vec<String> = changing.iter()
        .filter(|r| {
            let (file, _) = handler_body(&r.handler);
            let name = r.handler.last().unwrap();
            !checks_an_action(&code(&file), name, &mut HashSet::new())
        })
        .map(|r| format!("{} {}", r.method, r.path))
        .collect();
    assert!(unchecked.is_empty(),
        "these routes do not reach gate::check_action:\n{}", unchecked.join("\n"));
}

#[test]
fn the_scan_sees_every_registration() {
    let lib = code("lib.rs");
    let router = lib.split("#[cfg(test)]").next().unwrap();
    // Counted without the method names, so that a registration with one the
    // scan does not know (`head_async`, say) is noticed. The catch-all 404
    // is not a route.
    let registrations = router.match_indices("_async")
        .filter(|(i, m)| router[i + m.len()..].trim_start().starts_with('('))
        .filter(|(i, _)| !router[..*i].ends_with("any_method"))
        .count();
    assert_eq!(registered_routes().len(), registrations);
}

#[test]
fn a_token_that_could_not_be_checked_is_503_and_no_failed_sign_in() {
    use cesauth_core::admin::ports::AuthFailure;

    for (failure, status, audit_reason) in [
        (AuthFailure::MissingBearer,    401, Some("missing_bearer")),
        (AuthFailure::UnknownToken,     401, Some("unknown_token")),
        (AuthFailure::DisabledToken,    401, Some("disabled_token")),
        (AuthFailure::InsufficientRole, 403, Some("insufficient_role")),
        (AuthFailure::Unavailable,      503, None),
    ] {
        assert_eq!(super::failure_status(failure), status, "{failure:?}");
        assert_eq!(super::failure_reason(failure), audit_reason, "{failure:?}");
    }
}
