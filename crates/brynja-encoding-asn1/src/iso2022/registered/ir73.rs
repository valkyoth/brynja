//! Parallel Videotex controls (ETS 300 072, Part 1 §§3.3.2, 3.5–3.6).
use super::{INVALID, RegisteredError};

/// Consume an IR 73 attribute or presentation sequence.
pub fn consume(first: u8, rest: &[u8]) -> Result<&[u8], RegisteredError> {
    match first {
        0x80..=0x9a | 0x9c..=0x9f => return Ok(rest),
        0x9b => (),
        _ => return Err(INVALID),
    }
    let (&param, rest) = rest.split_first().ok_or(INVALID)?;
    if !param.is_ascii_digit() {
        return Err(RegisteredError::UnsupportedRepertoire);
    }
    let (&next, tail) = rest.split_first().ok_or(INVALID)?;
    if matches!(
        (param, next),
        (b'0'..=b'3', b'@' | 0x60)
            | (b'0'..=b'6', b'A')
            | (b'0'..=b'2', b'P' | b'Q' | b'S' | b'T')
            | (b'2', b'R')
    ) {
        return Ok(tail);
    }
    // Scrolling area: two explicit row numbers and a U/V terminator.
    // Either row can retain its leading zeros (§3.5.5).
    let (upper, rest) = row(param, rest)?;
    let (&separator, rest) = rest.split_first().ok_or(INVALID)?;
    if separator != b';' {
        return Err(RegisteredError::UnsupportedRepertoire);
    }
    let (&param, rest) = rest.split_first().ok_or(INVALID)?;
    let (lower, rest) = row(param, rest)?;
    let (&end, tail) = rest.split_first().ok_or(INVALID)?;
    if upper > lower || !matches!(end, b'U' | b'V') {
        return Err(RegisteredError::UnsupportedRepertoire);
    }
    Ok(tail)
}

fn row(first: u8, mut rest: &[u8]) -> Result<([u8; 3], &[u8]), RegisteredError> {
    if !first.is_ascii_digit() {
        return Err(RegisteredError::UnsupportedRepertoire);
    }
    // Left-pad to three digits so that byte order is numeric order.
    let mut value = [b'0', b'0', first];
    for _ in 0..2 {
        let Some((&digit, tail)) = rest.split_first() else {
            break;
        };
        if !digit.is_ascii_digit() {
            break;
        }
        let [_, a, b] = value;
        value = [a, b, digit];
        rest = tail;
    }
    if value == *b"000" {
        return Err(RegisteredError::UnsupportedRepertoire);
    }
    Ok((value, rest))
}
