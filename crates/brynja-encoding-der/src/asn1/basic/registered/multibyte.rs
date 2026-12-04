//! Assigned GL pairs for the registered Japanese and Chinese graphic sets.

use super::{BasicError, INVALID};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Set {
    Ir87,
    Ir165,
    Ir168,
}

pub(super) fn designation(intermediate: u8, rest: &[u8]) -> Result<(Set, &[u8]), BasicError> {
    let (set, suffix): (_, &[u8]) = match intermediate {
        b'$' if rest.starts_with(b"(") => (Set::Ir165, b"(E"),
        b'$' => (Set::Ir87, b"B"),
        b'&' => (Set::Ir168, b"@\x1b$B"),
        _ => return Err(BasicError::UnsupportedRepertoire),
    };
    match rest.strip_prefix(suffix) {
        Some(rest) => Ok((set, rest)),
        None if suffix.starts_with(rest) => Err(INVALID),
        None => Err(BasicError::UnsupportedRepertoire),
    }
}

impl Set {
    pub(super) fn assigned(self, row: u8, col: u8) -> bool {
        if self == Self::Ir165 {
            return chinese(row, col);
        }
        match row {
            0x21 | 0x30..=0x4e | 0x50..=0x73 => (0x21..=0x7e).contains(&col),
            0x22 => {
                matches!(col, 0x21..=0x2e | 0x3a..=0x41 | 0x4a..=0x50 | 0x5c..=0x6a | 0x72..=0x79 | 0x7e)
            }
            0x23 => col.is_ascii_alphanumeric(),
            0x24 => (0x21..=0x73).contains(&col),
            0x25 => (0x21..=0x76).contains(&col),
            0x26 => matches!(col, 0x21..=0x38 | 0x41..=0x58),
            0x27 => matches!(col, 0x21..=0x41 | 0x51..=0x71),
            0x28 => (0x21..=0x40).contains(&col),
            0x4f => (0x21..=0x53).contains(&col),
            // IR 168 adds section 84, positions 05 and 06 to IR 87.
            0x74 => {
                matches!(col, 0x21..=0x24) || (self == Self::Ir168 && matches!(col, 0x25 | 0x26))
            }
            _ => false,
        }
    }
}

// Corrected IR 165 charts (1994), sheets 3.562–586. Rows 88 and 89 are
// reserved for correspondence information, not assigned graphic characters.
fn chinese(row: u8, col: u8) -> bool {
    match row {
        0x21 | 0x23 | 0x2a | 0x2c..=0x2d | 0x2f..=0x56 | 0x58..=0x77 | 0x7a..=0x7e => {
            (0x21..=0x7e).contains(&col)
        }
        0x22 => matches!(col, 0x31..=0x62 | 0x65..=0x6e | 0x71..=0x7c),
        0x24 => (0x21..=0x73).contains(&col),
        0x25 => (0x21..=0x76).contains(&col),
        // Greek letters, followed by 22 background patterns.
        0x26 => matches!(col, 0x21..=0x38 | 0x41..=0x58 | 0x5c..=0x71),
        0x27 => matches!(col, 0x21..=0x41 | 0x51..=0x71),
        0x28 => matches!(col, 0x21..=0x40 | 0x45..=0x69),
        0x29 => (0x24..=0x6f).contains(&col),
        0x2b => (0x21..=0x40).contains(&col),
        0x2e => (0x21..=0x7c).contains(&col),
        0x57 => (0x21..=0x79).contains(&col),
        _ => false,
    }
}
