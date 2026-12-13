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
pub fn decode_subidentifier(contents: &[u8], start: usize) -> Result<(u64, usize), InvalidOid> {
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

// Each group denotes a nonnegative integer. The first absolute group packs
// the first two arcs: 0.x below 40, 1.x below 80, otherwise 2.x.
/// Check complete, nonempty absolute or relative OID contents without narrowing the arcs.
pub fn validate_groups(contents: &[u8]) -> Result<(), InvalidOid> {
    if contents.is_empty() {
        return Err(InvalidOid);
    }
    let mut next = 0;
    while next < contents.len() {
        next = scan_group(contents, next, |_| Ok(()))?;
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
