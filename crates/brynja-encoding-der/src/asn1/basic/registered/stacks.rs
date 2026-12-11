//! Reviewed pairs above one Latin letter, in transmission order (outer first).
use super::{G0, Pending};

// IR 53 cells. The source tables and case-paired witnesses are listed in the
// release notes. Do not commute the operands: EH/U and HE/U are distinct.
pub(super) fn above(first: u8, second: u8) -> &'static [u8] {
    match (first, second) {
        (0x40..=0x42 | 0x44, 0x43) => b"AEO",
        (0x40..=0x42 | 0x44, 0x46) | (0x42, 0x4a) => b"A",
        (0x41..=0x42, 0x45) => b"EO",
        (0x41 | 0x4f, 0x48) | (0x48, 0x45) => b"U",
        (0x42, 0x44) => b"OU",
        (0x42, 0x48) => b"IU",
        (0x45 | 0x48, 0x44) => b"O",
        (0x45, 0x47) => b"AO",
        (0x45, 0x48) => b"AOU",
        (0x47, 0x42 | 0x4f) => b"S",
        _ => b"",
    }
}

fn ansel_above(octet: u8) -> Option<u8> {
    // Only the eleven marks with shared witnesses. Caron is 69 in IR 231,
    // not the IR 53 umlaut, and 6A is ring above.
    match octet {
        0x60..=0x68 => octet.checked_sub(0x20),
        0x69 => Some(0x4f),
        0x6a => Some(0x4a),
        _ => None,
    }
}

pub(super) fn ansel(previous: Pending, next: Pending, first: u8, rest: &[u8]) -> (Pending, &[u8]) {
    if let [second, tail @ ..] = rest {
        if matches!(next, Pending::Letter(G0::Ir231) | Pending::FirstLetter(_))
            && matches!(first, 0x60..=0x6f | 0x7a..=0x7b | 0x7e)
            && matches!(second, 0x70..=0x79)
        {
            // A lower mark on a span half keeps the original letter obligation.
            return (next, tail);
        }
        if previous == Pending::None
            && let (Some(a), Some(b)) = (ansel_above(first), ansel_above(*second))
            && !above(a, b).is_empty()
        {
            return (Pending::AnselAsciiBase(a, b), tail);
        }
    }
    (next, rest)
}
