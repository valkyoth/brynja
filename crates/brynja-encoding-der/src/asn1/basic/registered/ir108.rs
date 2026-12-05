//! ISO-IR 108; ANSI X3.110-1983 §§4.3–4.4, 5.1. No presentation commands.

use super::BasicError;

/// After ESC %, consume A, default primary text and the standard return.
/// A checked run ends at the *first* non-text byte; never skip to a delimiter.
pub(super) fn primary_text(bytes: &[u8]) -> Result<&[u8], BasicError> {
    let unsupported = BasicError::UnsupportedRepertoire;
    let body = bytes.strip_prefix(b"A").ok_or(unsupported)?;
    let (first, rest) = body.split_first().ok_or(unsupported)?;
    if !(0x21..=0x7e).contains(first) {
        return Err(unsupported);
    }
    let end = rest
        .iter()
        .position(|b| !(0x20..=0x7e).contains(b))
        .ok_or(unsupported)?;
    rest.get(end..)
        .and_then(|tail| tail.strip_prefix(b"\x1b%@"))
        .ok_or(unsupported)
}
