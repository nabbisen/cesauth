use cesauth_core::ports::PortError;

use super::*;

#[test]
fn a_row_that_is_there_is_given() {
    let read: Result<Option<u8>, PortError> = Ok(Some(7));
    assert_eq!(one(read, "not found"), Ok(7));
}

#[test]
fn a_row_that_is_not_there_is_404_and_nothing_to_log() {
    let read: Result<Option<u8>, PortError> = Ok(None);
    assert_eq!(
        one(read, "organization not found"),
        Err(Refused { status: 404, message: "organization not found", cause: None }),
    );
}

#[test]
fn a_failed_read_is_500_and_keeps_the_cause() {
    let read: Result<Option<u8>, PortError> = Err(PortError::Unavailable);
    assert_eq!(
        one(read, "not found"),
        Err(Refused {
            status:  500,
            message: "storage error",
            cause:   Some("Unavailable".to_owned()),
        }),
    );
}
