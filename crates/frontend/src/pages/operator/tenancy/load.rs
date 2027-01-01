//! Reading one `.json` address of the console (RFC 189 §3.3). A page tells
//! "there is no such thing" from "you are not signed in" from "loading
//! failed", so this says which it was.

use serde::de::DeserializeOwned;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Loaded<T> {
    Ok(T),
    NotFound,
    SignedOut,
    /// Everything else, an answer that does not fit `T` included.
    Failed,
}

/// What an answer with this status and body is.
pub fn classify<T: DeserializeOwned>(status: u16, body: &str) -> Loaded<T> {
    match status {
        200 => serde_json::from_str(body).map_or(Loaded::Failed, Loaded::Ok),
        401 => Loaded::SignedOut,
        404 => Loaded::NotFound,
        _   => Loaded::Failed,
    }
}

/// Fetch `address`, continuing after `after` if it is a list.
pub async fn load<T: DeserializeOwned>(address: &str, after: Option<&str>) -> Loaded<T> {
    let mut request = gloo_net::http::Request::get(address).header("Accept", "application/json");
    if let Some(key) = after {
        request = request.query([("after", key)]);
    }
    let Ok(response) = request.send().await else {
        return Loaded::Failed;
    };
    match response.text().await {
        Ok(body) => classify(response.status(), &body),
        Err(_)   => Loaded::Failed,
    }
}
