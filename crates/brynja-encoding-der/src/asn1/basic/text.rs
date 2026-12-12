//! Standalone X.680 §41 repertoires and X.690 §8.23 transfer rules.

use super::{Asn1Error, CharacterString, CharacterStringKind};

mod repertoire;

pub(super) fn validate(kind: CharacterStringKind, bytes: &[u8]) -> Result<(), Asn1Error> {
    use CharacterStringKind::*;
    // Keep the older PKI decoder's scalar/width checks and its API contract.
    // No encoding form below can use a signature to change the byte order:
    // U+FEFF is always data, including at the beginning (10646 Annex H).
    let value = CharacterString::from_contents(kind, bytes)?;
    let valid = match kind {
        Numeric | Visible | Printable => true,
        Ia5 => transfer(bytes.iter().map(|&b| u32::from(b)), Form::Ia5),
        Utf8 => transfer(
            value
                .as_str()
                .ok_or(Asn1Error::InvalidCharacterString)?
                .chars()
                .map(u32::from),
            Form::Utf8,
        ),
        Bmp => transfer(
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&b| u32::from(u16::from_be_bytes(b))),
            Form::Fixed,
        ),
        Universal => transfer(
            bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|&b| u32::from_be_bytes(b)),
            Form::Fixed,
        ),
    };
    valid.then_some(()).ok_or(Asn1Error::InvalidCharacterString)
}

fn assigned(n: u32) -> bool {
    if n < 128 {
        return true;
    }
    let index = repertoire::RANGES.partition_point(|&(_, end)| end < n);
    repertoire::RANGES
        .get(index)
        .is_some_and(|&(start, _)| start <= n)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Form {
    Ia5,
    Utf8,
    Fixed,
}

#[derive(Clone, Copy)]
enum State {
    Plain,
    Escape,
    Intermediate,
    Parameters,
    Space,
}

// All decisions are on complete code positions, never the low octets of
// unrelated characters. ISO 2022 (ECMA-35 §13) distinguishes a complete
// escape sequence from the ESC character in isolation. For UCS-2/4, the
// exclusions are narrower: X.690 §8.23.9 permits presentation controls,
// but not code identification, invocation or subset selection.
fn transfer(codes: impl Iterator<Item = u32>, form: Form) -> bool {
    use State::*;
    let mut state = Plain;
    for code in codes {
        if !assigned(code) || (form != Form::Ia5 && matches!(code, 0x0e | 0x0f | 0x8e | 0x8f)) {
            return false;
        }
        state = match (state, code) {
            (_, 0x1b) => Escape,
            (Escape, 0x23) if form == Form::Fixed => Plain, // 3F control, not a designation
            (Escape | Intermediate, 0x20..=0x2f) => Intermediate,
            (Intermediate, 0x30..=0x7e) => return false,
            (Escape, 0x30..=0x7e) if form != Form::Fixed => return false,
            (Escape, 0x4e | 0x4f | 0x6e | 0x6f | 0x7c..=0x7e) => return false,
            // ISO 10646:2003 §16.3: IUCS = CSI Ps ... SPACE m.
            (_, 0x9b) | (Escape, 0x5b) => Parameters,
            (Parameters, 0x30..=0x39 | 0x3b) => Parameters,
            (Parameters, 0x20) => Space,
            (Space, 0x6d) => return false,
            _ => Plain,
        };
    }
    true
}
