use base64::{Engine, engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD}};

use super::*;

/// 32 bytes whose encodings differ between the two alphabets and need
/// padding, so that every form below is a different string.
const KEY: [u8; 32] = [0xfb; 32];

#[test]
fn every_base64_form_of_a_key_decodes() {
    let forms = [
        URL_SAFE_NO_PAD.encode(KEY),
        URL_SAFE.encode(KEY),
        STANDARD.encode(KEY),
        STANDARD_NO_PAD.encode(KEY),
    ];
    for form in &forms {
        assert_eq!(decode_public_key(form), Some(KEY), "{form}");
    }
    assert!(forms[0].contains('-') && forms[2].contains('+') && forms[2].ends_with('='));
}

#[test]
fn what_is_not_a_32_byte_key_is_refused() {
    for bad in ["", "not base64!", &URL_SAFE_NO_PAD.encode([1u8; 31]), &URL_SAFE_NO_PAD.encode([1u8; 33])] {
        assert_eq!(decode_public_key(bad), None, "{bad:?}");
    }
}

#[test]
fn a_key_is_published_as_base64url_without_padding() {
    let published = encode_public_key(&decode_public_key(&STANDARD.encode(KEY)).unwrap());
    assert_eq!(published, URL_SAFE_NO_PAD.encode(KEY));
}
