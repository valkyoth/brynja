//! Contents shared by INTEGER/ENUMERATED and the two binary OID forms.
//! X.690 §§8.3, 8.4, 8.19 and 8.20 apply before any DER restrictions.

/// Whether the first byte can be removed without changing the signed value.
#[must_use]
pub const fn redundant_sign(first: u8, second: u8) -> bool {
    (first == 0 && second & 0x80 == 0) || (first == 0xff && second & 0x80 != 0)
}

/// A minimal signed INTEGER has at least one byte and no redundant sign extension.
#[must_use]
pub fn minimal_integer(bytes: &[u8]) -> bool {
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    !rest
        .first()
        .is_some_and(|&second| redundant_sign(first, second))
}

/// Malformed OID contents or a subidentifier outside the selected numeric width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidOid;

/// Decode a single minimal base-128 subidentifier at a group boundary, returning
/// its value and the next offset. Reject groups too wide for u64.
pub fn decode_subidentifier_u64(contents: &[u8], start: usize) -> Result<(u64, usize), InvalidOid> {
    let mut value = 0_u64;
    let next = scan_group(contents, start, |digit| {
        value = value
            .checked_mul(128)
            .and_then(|current| current.checked_add(u64::from(digit)))
            .ok_or(InvalidOid)?;
        Ok(())
    })?;
    Ok((value, next))
}

/// Check complete, nonempty absolute or relative OID contents without narrowing the arcs.
/// Use [`validate_groups_u64`] instead if the consumer converts groups to numbers.
pub fn validate_groups_unbounded(contents: &[u8]) -> Result<(), InvalidOid> {
    validate(contents, |offset| scan_group(contents, offset, |_| Ok(())))
}

/// Check the same syntax, requiring every encoded group to fit in `u64`.
/// For an absolute OID this includes the *combined* first two arcs.
pub fn validate_groups_u64(contents: &[u8]) -> Result<(), InvalidOid> {
    validate(contents, |offset| {
        decode_subidentifier_u64(contents, offset).map(|(_, next)| next)
    })
}

fn validate(
    contents: &[u8],
    group: impl Fn(usize) -> Result<usize, InvalidOid>,
) -> Result<(), InvalidOid> {
    if contents.is_empty() {
        return Err(InvalidOid);
    }
    let mut next = 0;
    while next < contents.len() {
        next = group(next)?;
    }
    Ok(())
}

fn scan_group(
    contents: &[u8],
    start: usize,
    mut digit: impl FnMut(u8) -> Result<(), InvalidOid>,
) -> Result<usize, InvalidOid> {
    let first = contents.get(start).copied().ok_or(InvalidOid)?;
    if first == 0x80 {
        return Err(InvalidOid);
    }
    let mut position = start;
    loop {
        let octet = contents.get(position).copied().ok_or(InvalidOid)?;
        digit(octet & 0x7f)?;
        position = position.checked_add(1).ok_or(InvalidOid)?;
        if octet & 0x80 == 0 {
            return Ok(position);
        }
    }
}
