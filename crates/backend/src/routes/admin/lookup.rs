//! Looking something up for a console page.
//!
//! A read that failed is not a row that is not there, and it is not an
//! empty list or a zero. The reads of both consoles come through here, so
//! that a storage failure is answered 500, with its cause in the log, and
//! never with a value that could be real (RFC 189 §3.3).

use std::fmt::Debug;

use worker::{Response, Result};

#[cfg(test)]
mod tests;

/// What a request is answered with when a lookup cannot go on.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub status:  u16,
    pub message: &'static str,
    /// Why a read failed. `None` when the reads worked.
    pub cause:   Option<String>,
}

impl Refused {
    /// Log the cause, if there is one, and build the response.
    pub fn respond(self) -> Result<Response> {
        if let Some(cause) = &self.cause {
            worker::console_error!("storage read failed: {cause}");
        }
        Response::error(self.message, self.status)
    }
}

/// What a read gave, or 500.
pub fn read<T, E: Debug>(
    outcome: std::result::Result<T, E>,
) -> std::result::Result<T, Refused> {
    outcome.map_err(|e| Refused {
        status:  500,
        message: "storage error",
        cause:   Some(format!("{e:?}")),
    })
}

/// The row a read was for: 404 with `missing` if there is none, 500 if
/// the read failed.
pub fn one<T, E: Debug>(
    outcome: std::result::Result<Option<T>, E>,
    missing: &'static str,
) -> std::result::Result<T, Refused> {
    read(outcome)?.ok_or(Refused { status: 404, message: missing, cause: None })
}
