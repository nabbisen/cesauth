//! The one list of the console's pages (RFC 189 §3.4): rows, "Show more",
//! empty, failed.

use cesauth_core::i18n::{lookup, Locale, MessageKey};
use cesauth_core::tenancy::page::Page;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::de::DeserializeOwned;

use super::load::{load, Loaded};

/// Why there is no next page to add.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    SignedOut,
    Failed,
}

/// What a list has on the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListState<T> {
    pub rows: Vec<T>,
    /// The key the next page continues after. `None` on the last page.
    pub next: Option<String>,
    pub can_manage: Option<bool>,
    /// A page has arrived. Only then is having no rows a fact about the data.
    pub arrived: bool,
    pub busy: bool,
    pub problem: Option<Problem>,
}

impl<T> ListState<T> {
    pub fn new() -> Self {
        Self { rows: Vec::new(), next: None, can_manage: None, arrived: false, busy: false, problem: None }
    }

    /// Add a page, or say why there is none. The rows stay either way, and so
    /// does `next`, so that it can be asked for again.
    pub fn take(&mut self, answer: Loaded<Page<T>>) {
        self.busy = false;
        match answer {
            Loaded::Ok(page) => {
                self.rows.extend(page.items);
                self.next = page.next;
                self.can_manage = page.can_manage;
                self.arrived = true;
                self.problem = None;
            }
            Loaded::SignedOut => self.problem = Some(Problem::SignedOut),
            Loaded::NotFound | Loaded::Failed => self.problem = Some(Problem::Failed),
        }
    }

    /// Whether the list is known to have nothing in it.
    pub fn is_empty(&self) -> bool {
        self.arrived && self.rows.is_empty()
    }
}

/// What a page says when it could not read.
pub fn problem_message(problem: Problem, locale: Locale) -> AnyView {
    match problem {
        Problem::SignedOut => view! {
            <p role="alert">
                {lookup(MessageKey::ConsoleSignedOut, locale)}
                " "
                <a href="/admin/login">{lookup(MessageKey::LoginTitle, locale)}</a>
            </p>
        }.into_any(),
        Problem::Failed => view! {
            <p role="alert">{lookup(MessageKey::FetchFailed, locale)}</p>
        }.into_any(),
    }
}

/// Ask for the next page of the list at `address`.
pub fn fetch_page<T>(state: RwSignal<ListState<T>>, address: String)
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    let after = state.with_untracked(|s| s.next.clone());
    state.update(|s| s.busy = true);
    spawn_local(async move {
        let answer = load::<Page<T>>(&address, after.as_deref()).await;
        // The page may be gone by now.
        let _ = state.try_update(|s| s.take(answer));
    });
}

/// The list at `address`. The caller owns `state` and asks for the first page
/// with [`fetch_page`].
pub fn paged_list<T, R>(
    state:   RwSignal<ListState<T>>,
    address: String,
    headers: Vec<&'static str>,
    empty:   MessageKey,
    row:     R,
    locale:  Locale,
) -> impl IntoView
where
    T: DeserializeOwned + Clone + Send + Sync + 'static,
    R: Fn(&T) -> AnyView + Send + Sync + 'static,
{
    let row = StoredValue::new(row);
    let headers = StoredValue::new(headers);
    let address = StoredValue::new(address);
    view! {
        {move || state.with(|s| (!s.arrived && s.problem.is_none()).then(|| view! {
            <p aria-busy="true">{lookup(MessageKey::FetchLoading, locale)}</p>
        }))}
        {move || state.with(|s| s.is_empty().then(|| view! { <p>{lookup(empty, locale)}</p> }))}
        {move || state.with(|s| (!s.rows.is_empty()).then(|| view! {
            <table>
                <thead><tr>
                    {headers.with_value(|h| h.iter().map(|h| view! { <th>{*h}</th> }).collect::<Vec<_>>())}
                </tr></thead>
                <tbody>
                    {row.with_value(|row| s.rows.iter().map(row).collect::<Vec<_>>())}
                </tbody>
            </table>
        }))}
        {move || state.with(|s| s.problem).map(|p| problem_message(p, locale))}
        {move || state.with(|s| (s.next.is_some()).then(|| {
            let busy = s.busy;
            view! {
                <p>
                    <button type="button" disabled=busy
                        on:click=move |_| fetch_page(state, address.get_value())>
                        {lookup(MessageKey::ListShowMore, locale)}
                    </button>
                </p>
            }
        }))}
    }
}
