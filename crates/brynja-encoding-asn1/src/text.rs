//! Standalone X.680 §41 repertoires and X.690 §8.23 transfer rules.

mod repertoire;

/// Admitted universal character-string type.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum CharacterStringKind {
    /// ASN.1 UTF8String.
    Utf8,
    /// ASN.1 NumericString.
    Numeric,
    /// ASN.1 PrintableString.
    Printable,
    /// ASN.1 IA5String.
    Ia5,
    /// ASN.1 VisibleString.
    Visible,
    /// ASN.1 UniversalString in four-octet ISO/IEC 10646 form.
    Universal,
    /// ASN.1 BMPString in two-octet ISO/IEC 10646 form.
    Bmp,
}

/// Universal tag number for this repertoire.
#[must_use]
pub const fn string_tag(kind: CharacterStringKind) -> u64 {
    match kind {
        CharacterStringKind::Utf8 => 12,
        CharacterStringKind::Numeric => 18,
        CharacterStringKind::Printable => 19,
        CharacterStringKind::Ia5 => 22,
        CharacterStringKind::Visible => 26,
        CharacterStringKind::Universal => 28,
        CharacterStringKind::Bmp => 30,
    }
}

/// Check just the alphabet, width and scalar validity, not transfer restrictions.
/// Only for the historical PKI reader: this can accept unassigned characters
/// and controls. Use [`valid_transfer`] for the full transfer check.
#[must_use]
pub fn scalars_only_legacy(kind: CharacterStringKind, bytes: &[u8]) -> bool {
    match kind {
        CharacterStringKind::Utf8 => core::str::from_utf8(bytes).is_ok(),
        CharacterStringKind::Numeric => bytes
            .iter()
            .all(|octet| octet.is_ascii_digit() || *octet == b' '),
        CharacterStringKind::Printable => bytes.iter().all(is_printable),
        CharacterStringKind::Ia5 => bytes.iter().all(u8::is_ascii),
        CharacterStringKind::Visible => bytes.iter().all(|octet| (0x20..=0x7e).contains(octet)),
        CharacterStringKind::Universal => valid_universal(bytes),
        CharacterStringKind::Bmp => valid_bmp(bytes),
    }
}

fn is_printable(octet: &u8) -> bool {
    octet.is_ascii_alphanumeric()
        || matches!(
            *octet,
            b' ' | b'\'' | b'(' | b')' | b'+' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
        )
}

fn valid_bmp(bytes: &[u8]) -> bool {
    let (units, tail) = bytes.as_chunks::<2>();
    tail.is_empty()
        && units.iter().all(|&array| {
            let scalar = u16::from_be_bytes(array);
            !(0xd800..=0xdfff).contains(&scalar)
        })
}

fn valid_universal(bytes: &[u8]) -> bool {
    let (units, tail) = bytes.as_chunks::<4>();
    tail.is_empty()
        && units
            .iter()
            .all(|&array| char::from_u32(u32::from_be_bytes(array)).is_some())
}

/// Check a complete string's scalars, assignments and transfer syntax.
/// This is not a display-safety or identity comparison policy.
#[must_use]
pub fn valid_transfer(kind: CharacterStringKind, bytes: &[u8]) -> bool {
    use CharacterStringKind::*;
    // No encoding form below can use a signature to change the byte order:
    // U+FEFF is always data, including at the beginning (10646 Annex H).
    match kind {
        Utf8 => core::str::from_utf8(bytes)
            .is_ok_and(|value| transfer(value.chars().map(u32::from), Form::Utf8)),
        _ if !scalars_only_legacy(kind, bytes) => false,
        Numeric | Visible | Printable => true,
        Ia5 => transfer(bytes.iter().map(|&b| u32::from(b)), Form::Ia5),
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
    }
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
