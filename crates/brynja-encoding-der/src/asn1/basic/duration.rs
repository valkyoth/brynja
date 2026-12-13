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

// X.690 §11.9: omit nonfinal zero units, preserving final precision.
fn visit<'a>(
    bytes: &'a [u8],
    strict: bool,
    mut retain: impl FnMut(Piece<'a>) -> Result<(), Asn1Error>,
) -> Result<(), Asn1Error> {
    let mut emitted_clock = false;
    let mut outcome = Ok(());
    let spelling = brynja_encoding_asn1::__codec::time::duration(bytes, |piece| {
        if outcome.is_ok() && !piece.nonfinal_zero {
            outcome = retain(Piece {
                number: piece.number,
                unit: piece.unit,
                time_marker: piece.clock && !emitted_clock,
            });
            emitted_clock |= piece.clock;
        }
    })
    .ok_or(Asn1Error::InvalidTime)?;
    if strict && (spelling.comma || spelling.nonfinal_zero) {
        return Err(Asn1Error::InvalidTime);
    }
    outcome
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
