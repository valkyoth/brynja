//! DURATION designations (X.680 §38.3.6, X.690 §§8.26.5 and 11.9.1).

use super::{Asn1Error, BasicError, BasicType, BasicValue};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
struct Piece<'a> {
    number: &'a [u8],
    unit: u8,
    time_marker: bool,
}

// Visit only the components that survive DER canonicalization. Every input
// component, even one that can be omitted on write, must satisfy the grammar.
fn visit<'a>(
    mut bytes: &'a [u8],
    strict: bool,
    mut retain: impl FnMut(Piece<'a>) -> Result<(), Asn1Error>,
) -> Result<(), Asn1Error> {
    let invalid = Asn1Error::InvalidTime;
    let mut previous = 0;
    let mut clock = false;
    let mut emitted_clock = false;
    loop {
        if let Some(after) = bytes.strip_prefix(b"T") {
            if clock {
                return Err(invalid);
            }
            clock = true;
            bytes = after;
        }
        let boundary = bytes
            .iter()
            .position(u8::is_ascii_alphabetic)
            .ok_or(invalid)?;
        let (number, suffix) = bytes.split_at(boundary);
        let (&unit, rest) = suffix.split_first().ok_or(invalid)?;
        let rank = match (clock, unit) {
            (false, b'W') if previous == 0 && rest.is_empty() => 1,
            (false, b'Y') => 1,
            (false, b'M') => 2,
            (false, b'D') => 3,
            (true, b'H') => 4,
            (true, b'M') => 5,
            (true, b'S') => 6,
            _ => return Err(invalid),
        };
        if rank <= previous {
            return Err(invalid);
        }
        previous = rank;

        let digit_end = number
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(number.len());
        let (whole, tail) = number.split_at(digit_end);
        if whole.is_empty() || (whole.len() > 1 && whole.starts_with(b"0")) {
            return Err(invalid);
        }
        if let Some((&separator, fraction)) = tail.split_first()
            && (!(separator == b'.' || (!strict && separator == b','))
                || !rest.is_empty()
                || fraction.is_empty()
                || !fraction.iter().all(u8::is_ascii_digit))
        {
            return Err(invalid);
        }
        if number == b"0" && !rest.is_empty() {
            if strict {
                return Err(invalid);
            }
        } else {
            retain(Piece {
                number,
                unit,
                time_marker: clock && !emitted_clock,
            })?;
            emitted_clock |= clock;
        }
        if rest.is_empty() {
            return Ok(());
        }
        bytes = rest;
    }
}

pub(super) fn validate(contents: &[u8]) -> Result<(), Asn1Error> {
    visit(contents, true, |_| Ok(()))
}

impl<'a> BasicValue<'a> {
    /// Constructs a DURATION from ASN.1 designation text (e.g. `P29MT0,00M`,
    /// without quotation marks). Omits nonfinal zero units and the initial P,
    /// changes a decimal comma to a point, and preserves final-unit precision.
    /// Does not carry units or approximate a month in seconds. The input
    /// including P must fit `max_octets`; on error the workspace is unchanged.
    /// Use [`BasicType::decode_exact`] for wire input, which must already be DER.
    pub fn duration_from_notation(
        notation: &[u8],
        max_octets: usize,
        workspace: &'a mut [u8],
    ) -> Result<Self, BasicError> {
        if notation.len() > max_octets {
            return Err(BasicError::ContentsLimit);
        }
        let body = notation
            .strip_prefix(b"P")
            .ok_or(BasicError::Value(Asn1Error::InvalidTime))?;
        // Y M D H M S, or W alone. Validate and size before borrowing output.
        let mut pieces = [None; 6];
        let mut slots = pieces.iter_mut();
        let mut size = 0usize;
        visit(body, false, |p| {
            *slots.next().ok_or(Asn1Error::InvalidTime)? = Some(p);
            size = size
                .checked_add(p.number.len())
                .and_then(|n| n.checked_add(if p.time_marker { 2 } else { 1 }))
                .ok_or(Asn1Error::ValueOverflow)?;
            Ok(())
        })
        .map_err(BasicError::Value)?;
        let contents = workspace
            .get_mut(..size)
            .ok_or(BasicError::WorkspaceTooSmall)?;
        let octets = pieces.into_iter().flatten().flat_map(|p| {
            p.time_marker
                .then_some(b'T')
                .into_iter()
                .chain(p.number.iter().map(|&b| if b == b',' { b'.' } else { b }))
                .chain(core::iter::once(p.unit))
        });
        for (out, b) in contents.iter_mut().zip(octets) {
            *out = b;
        }
        Ok(Self {
            kind: BasicType::Duration,
            contents,
            agreement: false,
        })
    }
}
