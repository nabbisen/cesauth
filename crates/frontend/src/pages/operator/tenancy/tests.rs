use cesauth_core::tenancy::page::Page;
use serde::Deserialize;

use super::list::{ListState, Problem};
use super::load::{classify, Loaded};

#[derive(Debug, PartialEq, Deserialize)]
struct Answer {
    n: u32,
}

#[test]
fn each_way_of_not_loading_is_told_apart() {
    assert_eq!(classify::<Answer>(200, r#"{"n":1}"#), Loaded::Ok(Answer { n: 1 }));
    assert_eq!(classify::<Answer>(401, "unknown admin token"), Loaded::SignedOut);
    assert_eq!(classify::<Answer>(404, "not found"), Loaded::NotFound);
    for status in [403, 500, 503] {
        assert_eq!(classify::<Answer>(status, r#"{"n":1}"#), Loaded::Failed, "{status}");
    }
    // A 200 that does not fit is not half a page.
    assert_eq!(classify::<Answer>(200, r#"{"m":1}"#), Loaded::Failed);
    assert_eq!(classify::<Answer>(200, "<html></html>"), Loaded::Failed);
}

fn page(items: &[u32], next: Option<&str>) -> Loaded<Page<u32>> {
    Loaded::Ok(Page { items: items.to_vec(), next: next.map(str::to_owned), can_manage: None })
}

#[test]
fn a_list_is_empty_only_when_an_empty_page_arrived() {
    let mut list = ListState::<u32>::new();
    assert!(!list.is_empty(), "nothing has arrived");
    list.take(Loaded::Failed);
    assert!(!list.is_empty(), "a failure says nothing about the data");
    assert_eq!(list.problem, Some(Problem::Failed));
    list.take(page(&[], None));
    assert!(list.is_empty());
    assert_eq!(list.problem, None);
}

#[test]
fn show_more_adds_rows_and_a_failure_keeps_them() {
    let mut list = ListState::<u32>::new();
    list.take(page(&[1, 2], Some("b")));
    list.take(Loaded::Failed);
    assert_eq!(list.rows, [1, 2], "the rows stay");
    assert_eq!(list.next.as_deref(), Some("b"), "and the page can be asked for again");
    assert_eq!(list.problem, Some(Problem::Failed));

    list.take(Loaded::SignedOut);
    assert_eq!(list.problem, Some(Problem::SignedOut));

    list.take(page(&[3], None));
    assert_eq!(list.rows, [1, 2, 3]);
    assert_eq!(list.next, None);
    assert_eq!(list.problem, None);
}

#[test]
fn a_list_of_a_tenant_that_is_gone_has_failed() {
    let mut list = ListState::<u32>::new();
    list.take(Loaded::NotFound);
    assert_eq!(list.problem, Some(Problem::Failed));
    assert!(!list.is_empty());
}
