//! The one list of the console's pages (RFC 189 §3.4): rows, "Show more",
//! empty, failed.

use cesauth_core::i18n::{lookup, Locale, MessageKey};
use cesauth_core::tenancy::page::Page;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::de::DeserializeOwned;
use wasm_bindgen::JsCast;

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
    /// The row that "Show more" added first: the keyboard goes there.
    pub added: Option<usize>,
}

impl<T> ListState<T> {
    pub fn new() -> Self {
        Self {
            rows: Vec::new(), next: None, can_manage: None,
            arrived: false, busy: false, problem: None, added: None,
        }
    }

    /// Begin to ask for the next page, and say what it continues after.
    /// `None` while a page is already on its way: it is not asked for twice.
    pub fn start(&mut self) -> Option<Option<String>> {
        if self.busy {
            return None;
        }
        self.busy = true;
        self.problem = None;
        Some(self.next.clone())
    }

    /// Add a page, or say why there is none. The rows stay either way, and so
    /// does `next`, so that it can be asked for again.
    pub fn take(&mut self, answer: Loaded<Page<T>>) {
        self.busy = false;
        match answer {
            Loaded::Ok(page) => {
                let shown = self.rows.len();
                self.rows.extend(page.items);
                // The first page leaves the keyboard where it is. A later one
                // that brought nothing leaves it at the last row, because the
                // button is gone.
                if self.arrived {
                    self.added = Some(shown.min(self.rows.len().saturating_sub(1)));
                }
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
    let Some(after) = state.try_update(|s| s.start()).flatten() else {
        return;
    };
    spawn_local(async move {
        let answer = load::<Page<T>>(&address, after.as_deref()).await;
        // The page may be gone by now.
        let _ = state.try_update(|s| s.take(answer));
    });
}

/// Move the keyboard to the row at `index`. Without this it falls back to the
/// top of the page when the last "Show more" button goes away.
fn focus_row(body: NodeRef<leptos::html::Tbody>, index: usize) {
    let Some(body) = body.get_untracked() else {
        return;
    };
    let body: &web_sys::Element = body.as_ref();
    let Ok(Some(row)) = body.query_selector(&format!("tr:nth-child({})", index + 1)) else {
        return;
    };
    // A row can take the focus only with a `tabindex`.
    let _ = row.set_attribute("tabindex", "-1");
    if let Ok(row) = row.dyn_into::<web_sys::HtmlElement>() {
        let _ = row.focus();
    }
}

/// The list at `address`. The caller owns `state` and asks for the first page
/// with [`fetch_page`].
///
/// What can hold the focus, the rows and the button, is kept from one state to
/// the next and not built anew.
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
    let shown = Memo::new(move |_| state.with(|s| s.rows.len()));
    let has_next = Memo::new(move |_| state.with(|s| s.next.is_some()));
    let busy = Memo::new(move |_| state.with(|s| s.busy));
    let problem = Memo::new(move |_| state.with(|s| s.problem));
    let added = Memo::new(move |_| state.with(|s| s.added));
    let body = NodeRef::<leptos::html::Tbody>::new();
    Effect::new(move |_| {
        if let Some(index) = added.get() {
            // Once the new rows are in the page.
            request_animation_frame(move || focus_row(body, index));
        }
    });
    view! {
        {move || state.with(|s| (!s.arrived && s.problem.is_none()).then(|| view! {
            <p aria-busy="true">{lookup(MessageKey::FetchLoading, locale)}</p>
        }))}
        {move || state.with(|s| s.is_empty().then(|| view! { <p>{lookup(empty, locale)}</p> }))}
        <Show when=move || { shown.get() > 0 }>
            <table>
                <thead><tr>
                    {headers.with_value(|h| h.iter().map(|h| view! { <th>{*h}</th> }).collect::<Vec<_>>())}
                </tr></thead>
                <tbody node_ref=body>
                    // Rows are only ever added at the end.
                    <For
                        each=move || 0..shown.get()
                        key=|index| *index
                        children=move |index| state.with_untracked(|s| row.with_value(|row| row(&s.rows[index])))
                    />
                </tbody>
            </table>
        </Show>
        {move || problem.get().map(|p| problem_message(p, locale))}
        <Show when=move || has_next.get()>
            <p>
                // Not `disabled`: that would drop the focus. A click while the
                // page is on its way does nothing.
                <button type="button"
                    aria-disabled=move || busy.get().then_some("true")
                    on:click=move |_| fetch_page(state, address.get_value())>
                    {lookup(MessageKey::ListShowMore, locale)}
                </button>
            </p>
        </Show>
    }
}
