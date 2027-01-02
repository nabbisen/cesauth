use super::*;

#[test]
fn the_total_is_all_four() {
    let counts = TenantStatusCounts::from_rows([
        ("active", 7), ("pending", 1), ("deleted", 3), ("suspended", 2),
    ]).unwrap();
    assert_eq!(counts, TenantStatusCounts { pending: 1, active: 7, suspended: 2, deleted: 3 });
    let overview = Overview::new(counts, false);
    assert_eq!(overview.total, 13);
    assert_eq!(
        serde_json::to_value(overview).unwrap(),
        serde_json::json!({
            "pending": 1, "active": 7, "suspended": 2, "deleted": 3, "total": 13,
            "can_manage": false,
        }),
    );
}

#[test]
fn a_status_with_no_tenant_counts_nought() {
    let counts = TenantStatusCounts::from_rows([("active", 1)]).unwrap();
    assert_eq!((counts.pending, counts.suspended, counts.deleted, counts.total()), (0, 0, 0, 1));
    assert_eq!(TenantStatusCounts::from_rows([]).unwrap().total(), 0);
}

#[test]
fn an_unknown_status_is_an_error_and_not_left_out() {
    let counted = TenantStatusCounts::from_rows([("active", 1), ("archived", 1)]);
    assert!(matches!(counted, Err(PortError::Serialization)), "{counted:?}");
}
