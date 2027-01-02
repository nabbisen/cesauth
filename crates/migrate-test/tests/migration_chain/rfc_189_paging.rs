//! The console's pages (RFC 189 §3.4), read from SQL with the text the D1
//! adapter runs, and from the in-memory adapter. Both must give the same.

use cesauth_adapter_test::tenancy::{
    InMemoryGroupRepository, InMemoryMembershipRepository, InMemoryOrganizationRepository,
    InMemoryTenantRepository,
};
use cesauth_core::tenancy::console::{self, TenantStatusCounts};
use cesauth_core::tenancy::page::{self, Page, PAGE_READ};
use cesauth_core::tenancy::ports::{
    GroupRepository, MembershipRepository, OrganizationRepository, TenantRepository,
};
use cesauth_core::tenancy::types::{
    Group, GroupParent, GroupStatus, Organization, OrganizationStatus, Tenant, TenantMembership,
    TenantMembershipRole, TenantStatus,
};
use rusqlite::{params, Connection};

use super::common::*;

const SIZES: [usize; 4] = [0, 50, 51, 101];
const T: &str = "tenant-default";

/// Keys with capitals, which sort before every small letter by bytes.
fn keys(n: usize) -> Vec<String> {
    (0..n)
        .map(|i| format!("{}-{i:03}", ["a", "Z", "m", "B"][i % 4]))
        .collect()
}

fn db() -> Connection {
    let conn = apply_all_migrations().unwrap();
    conn.execute("DELETE FROM tenants", []).unwrap();
    conn.execute(
        "INSERT INTO tenants (id, slug, display_name, status, created_at, updated_at)
         VALUES (?1, 'home', 'Home', 'active', 0, 0)",
        params![T],
    ).unwrap();
    conn
}

fn sql_page(conn: &Connection, column: &str, tail: &str, binds: &[&dyn rusqlite::ToSql]) -> Page<String> {
    let rows = conn
        .prepare(&format!("SELECT {column} {tail}")).unwrap()
        .query_map(binds, |r| r.get::<_, String>(0)).unwrap()
        .collect::<Result<Vec<_>, _>>().unwrap();
    Page::cut(rows, |k| k)
}

/// Every page, following `next`.
async fn all_pages<F>(mut read: F) -> Vec<Vec<String>>
where
    F: AsyncFnMut(Option<String>) -> Page<String>,
{
    let mut pages = Vec::new();
    let mut after = None;
    loop {
        let p = read(after).await;
        pages.push(p.items);
        match p.next {
            Some(k) => after = Some(k),
            None => return pages,
        }
        assert!(pages.len() < 10, "paging does not end");
    }
}

fn check(what: &str, n: usize, memory: Vec<Vec<String>>, sql: Vec<Vec<String>>) {
    let mut expected = keys(n);
    expected.sort();
    let sizes: Vec<usize> = sql.iter().map(Vec::len).collect();
    let wanted = match n {
        0 => vec![0],
        50 => vec![50],
        51 => vec![50, 1],
        _ => vec![50, 50, 1],
    };
    assert_eq!(sizes, wanted, "{what}, {n} rows");
    assert_eq!(sql.concat(), expected, "{what}, {n} rows: SQL");
    assert_eq!(memory, sql, "{what}, {n} rows: the two adapters differ");
}

#[tokio::test]
async fn tenants_deleted_ones_included() {
    for n in SIZES {
        let conn = db();
        conn.execute("DELETE FROM tenants", []).unwrap();
        let repo = InMemoryTenantRepository::default();
        for (i, slug) in keys(n).into_iter().enumerate() {
            let status = if i % 7 == 0 { TenantStatus::Deleted } else { TenantStatus::Active };
            let status_text = if i % 7 == 0 { "deleted" } else { "active" };
            conn.execute(
                "INSERT INTO tenants (id, slug, display_name, status, created_at, updated_at)
                 VALUES (?1, ?1, 'x', ?2, 0, 0)",
                params![slug, status_text],
            ).unwrap();
            repo.create(&Tenant {
                id: slug.clone(), slug, display_name: "x".into(), status,
                created_at: 0, updated_at: 0,
            }).await.unwrap();
        }
        let memory = all_pages(async |after| {
            let rows = repo.page(after.as_deref(), PAGE_READ).await.unwrap();
            Page::cut(rows.into_iter().map(|t| t.slug).collect(), |k: &String| k)
        }).await;
        let sql = all_pages(async |after| {
            sql_page(&conn, "slug", page::TENANTS_SQL, params![after.unwrap_or_default(), PAGE_READ])
        }).await;
        check("tenants", n, memory, sql);
    }
}

#[tokio::test]
async fn organizations_of_one_tenant_deleted_ones_included() {
    for n in SIZES {
        let conn = db();
        let repo = InMemoryOrganizationRepository::default();
        for (i, slug) in keys(n).into_iter().enumerate() {
            let deleted = i % 7 == 0;
            conn.execute(
                "INSERT INTO organizations (id, tenant_id, slug, display_name, status, created_at, updated_at)
                 VALUES (?1, ?2, ?1, 'x', ?3, 0, 0)",
                params![slug, T, if deleted { "deleted" } else { "active" }],
            ).unwrap();
            repo.create(&Organization {
                id: slug.clone(), tenant_id: T.into(), slug, display_name: "x".into(),
                status: if deleted { OrganizationStatus::Deleted } else { OrganizationStatus::Active },
                parent_organization_id: None, created_at: 0, updated_at: 0,
            }).await.unwrap();
        }
        let memory = all_pages(async |after| {
            let rows = repo.page_for_tenant(T, after.as_deref(), PAGE_READ).await.unwrap();
            Page::cut(rows.into_iter().map(|o| o.slug).collect(), |k: &String| k)
        }).await;
        let sql = all_pages(async |after| {
            sql_page(&conn, "slug", page::ORGANIZATIONS_SQL,
                     params![T, after.unwrap_or_default(), PAGE_READ])
        }).await;
        check("organizations", n, memory, sql);
    }
}

#[tokio::test]
async fn groups_directly_under_a_tenant_without_the_deleted_ones() {
    for n in SIZES {
        let conn = db();
        conn.execute(
            "INSERT INTO organizations (id, tenant_id, slug, display_name, status, created_at, updated_at)
             VALUES ('o-1', ?1, 'org', 'x', 'active', 0, 0)",
            params![T],
        ).unwrap();
        let repo = InMemoryGroupRepository::default();
        // The listed ones, then three deleted ones and three of an organization.
        let listed = keys(n).into_iter().map(|k| (k, "tenant", "active"));
        let deleted = (0..3).map(|i| (format!("gone-{i}"), "tenant", "deleted"));
        let nested = (0..3).map(|i| (format!("inner-{i}"), "organization", "active"));
        for (slug, kind, status) in listed.chain(deleted).chain(nested) {
            let org = (kind == "organization").then_some("o-1");
            conn.execute(
                "INSERT INTO groups (id, tenant_id, parent_kind, organization_id, slug, display_name, status, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?1, 'x', ?5, 0, 0)",
                params![slug, T, kind, org, status],
            ).unwrap();
            repo.create(&Group {
                id: slug.clone(), tenant_id: T.into(), slug, display_name: "x".into(),
                parent: match org {
                    Some(o) => GroupParent::Organization { organization_id: o.into() },
                    None => GroupParent::Tenant,
                },
                status: if status == "deleted" { GroupStatus::Deleted } else { GroupStatus::Active },
                parent_group_id: None, created_at: 0, updated_at: 0,
            }).await.unwrap();
        }
        let memory = all_pages(async |after| {
            let rows = repo.page_tenant_scoped(T, after.as_deref(), PAGE_READ).await.unwrap();
            Page::cut(rows.into_iter().map(|g| g.slug).collect(), |k: &String| k)
        }).await;
        let sql = all_pages(async |after| {
            sql_page(&conn, "slug", page::TENANT_GROUPS_SQL,
                     params![T, after.unwrap_or_default(), PAGE_READ])
        }).await;
        check("groups", n, memory, sql);
    }
}

#[tokio::test]
async fn members_of_a_tenant_by_user_id() {
    for n in SIZES {
        let conn = db();
        let repo = InMemoryMembershipRepository::default();
        for user in keys(n) {
            conn.execute(
                "INSERT INTO users (id, tenant_id, email, email_verified, account_type, status, created_at, updated_at)
                 VALUES (?1, ?2, ?1 || '@example.invalid', 1, 'human_user', 'active', 0, 0)",
                params![user, T],
            ).unwrap();
            conn.execute(
                "INSERT INTO user_tenant_memberships (tenant_id, user_id, role, joined_at)
                 VALUES (?1, ?2, 'member', 0)",
                params![T, user],
            ).unwrap();
            repo.add_tenant_membership(&TenantMembership {
                tenant_id: T.into(), user_id: user,
                role: TenantMembershipRole::Member, joined_at: 0,
            }).await.unwrap();
        }
        let memory = all_pages(async |after| {
            let rows = repo.page_tenant_members(T, after.as_deref(), PAGE_READ).await.unwrap();
            Page::cut(rows.into_iter().map(|m| m.user_id).collect(), |k: &String| k)
        }).await;
        let sql = all_pages(async |after| {
            sql_page(&conn, "user_id", page::TENANT_MEMBERS_SQL,
                     params![T, after.unwrap_or_default(), PAGE_READ])
        }).await;
        check("members", n, memory, sql);
    }
}

/// The overview's numbers add up to its total, and the total is the number of
/// rows of the list over all its pages (RFC 189, acceptance 4).
#[tokio::test]
async fn the_counts_add_up_to_the_rows_of_the_list() {
    const STATUSES: [(TenantStatus, &str); 4] = [
        (TenantStatus::Pending, "pending"), (TenantStatus::Active, "active"),
        (TenantStatus::Suspended, "suspended"), (TenantStatus::Deleted, "deleted"),
    ];
    for n in SIZES {
        let conn = db();
        conn.execute("DELETE FROM tenants", []).unwrap();
        let repo = InMemoryTenantRepository::default();
        for (i, slug) in keys(n).into_iter().enumerate() {
            // Unequal shares, so that a count in the wrong place shows.
            let (status, text) = STATUSES[[0, 1, 1, 1, 2, 2, 3][i % 7]];
            conn.execute(
                "INSERT INTO tenants (id, slug, display_name, status, created_at, updated_at)
                 VALUES (?1, ?1, 'x', ?2, 0, 0)",
                params![slug, text],
            ).unwrap();
            repo.create(&Tenant {
                id: slug.clone(), slug, display_name: "x".into(), status,
                created_at: 0, updated_at: 0,
            }).await.unwrap();
        }
        let rows = conn
            .prepare(console::TENANTS_BY_STATUS_SQL).unwrap()
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).unwrap()
            .collect::<Result<Vec<_>, _>>().unwrap();
        let sql = TenantStatusCounts::from_rows(rows.iter().map(|(s, n)| (s.as_str(), *n))).unwrap();
        assert_eq!(sql, repo.count_by_status().await.unwrap(), "{n} rows: the two adapters differ");

        let listed = all_pages(async |after| {
            sql_page(&conn, "slug", page::TENANTS_SQL, params![after.unwrap_or_default(), PAGE_READ])
        }).await.concat().len();
        assert_eq!(sql.total(), listed as i64, "{n} rows");
        assert_eq!(listed, n);
    }
}
