//! `grantable_roles`: a person may hand out only what they hold.

use super::common::*;
use super::super::service::grantable_roles;
use crate::types::UserId;

const NOW: i64 = 100;

fn tenant_scope(id: &str) -> Scope {
    Scope::Tenant { tenant_id: id.into() }
}

/// Two permissions for the granter's role; candidates around them.
async fn catalogue() -> StubRoles {
    let roles = StubRoles::default();
    for r in [
        role("granter",     None,        "granter",     &["a", "b"]),
        role("same",        None,        "same",        &["b", "a"]),
        role("fewer",       None,        "fewer",       &["a"]),
        role("one-missing", None,        "one-missing", &["a", "b", "c"]),
        role("empty",       None,        "empty",       &[]),
        role("own",         Some("t-1"), "own",         &["a"]),
        role("foreign",     Some("t-2"), "foreign",     &["a"]),
    ] {
        roles.create(&r).await.unwrap();
    }
    roles
}

async fn ids(assignments: &StubAssignments, roles: &StubRoles) -> Vec<String> {
    let mut ids: Vec<String> = grantable_roles(assignments, roles, &UserId::from_storage("u"), "t-1", NOW)
        .await.unwrap()
        .into_iter().map(|r| r.id).collect();
    ids.sort();
    ids
}

async fn holding(scope: Scope, expires_at: Option<i64>) -> StubAssignments {
    let assignments = StubAssignments::default();
    let mut a = assignment("a-1", "u", "granter", scope);
    a.expires_at = expires_at;
    assignments.create(&a).await.unwrap();
    assignments
}

#[tokio::test]
async fn the_same_set_or_less_may_be_given() {
    let roles = catalogue().await;
    let got = ids(&holding(tenant_scope("t-1"), None).await, &roles).await;
    assert_eq!(got, ["empty", "fewer", "granter", "own", "same"]);
}

#[tokio::test]
async fn one_missing_permission_is_enough_to_refuse() {
    let roles = catalogue().await;
    let got = ids(&holding(tenant_scope("t-1"), None).await, &roles).await;
    assert!(!got.iter().any(|id| id == "one-missing"), "{got:?}");
}

#[tokio::test]
async fn a_role_of_another_tenant_is_never_offered() {
    let roles = catalogue().await;
    let got = ids(&holding(Scope::System, None).await, &roles).await;
    assert!(!got.iter().any(|id| id == "foreign"), "{got:?}");
    assert!(got.iter().any(|id| id == "own"), "{got:?}");
}

#[tokio::test]
async fn an_expired_assignment_gives_nothing_to_pass_on() {
    let roles = catalogue().await;
    let got = ids(&holding(tenant_scope("t-1"), Some(NOW)).await, &roles).await;
    assert_eq!(got, ["empty"], "only the role without permissions is left");
}

#[tokio::test]
async fn permissions_held_elsewhere_do_not_count() {
    let roles = catalogue().await;
    for scope in [
        tenant_scope("t-2"),
        Scope::Organization { organization_id: "o-1".into() },
    ] {
        let got = ids(&holding(scope, None).await, &roles).await;
        assert_eq!(got, ["empty"]);
    }
}

#[tokio::test]
async fn permissions_add_up_over_several_assignments() {
    let roles = catalogue().await;
    roles.create(&role("only-c", None, "only-c", &["c"])).await.unwrap();
    let assignments = holding(tenant_scope("t-1"), None).await;
    assignments.create(&assignment("a-2", "u", "only-c", tenant_scope("t-1"))).await.unwrap();
    assert!(ids(&assignments, &roles).await.iter().any(|id| id == "one-missing"));
}

/// Assignments that cannot be read.
struct Unreadable;

impl RoleAssignmentRepository for Unreadable {
    async fn create(&self, _: &RoleAssignment) -> PortResult<()> { Err(PortError::Unavailable) }
    async fn delete(&self, _: &str) -> PortResult<()> { Err(PortError::Unavailable) }
    async fn list_for_user(&self, _: &str) -> PortResult<Vec<RoleAssignment>> {
        Err(PortError::Unavailable)
    }
    async fn list_in_scope(&self, _: &Scope) -> PortResult<Vec<RoleAssignment>> {
        Err(PortError::Unavailable)
    }
    async fn purge_expired(&self, _: i64) -> PortResult<u64> { Err(PortError::Unavailable) }
}

#[tokio::test]
async fn a_storage_error_refuses() {
    let roles = catalogue().await;
    let got = grantable_roles(&Unreadable, &roles, &UserId::from_storage("u"), "t-1", NOW).await;
    assert!(got.is_err(), "{got:?}");
}
