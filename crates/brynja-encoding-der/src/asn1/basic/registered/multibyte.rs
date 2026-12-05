//! Assigned GL pairs for the registered Japanese, Chinese and Korean graphic sets.

use super::{BasicError, BasicType, INVALID};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Set {
    Ir42,
    Ir58,
    Ir87,
    Ir149,
    Ir159,
    Ir165,
    Ir168,
    Ir228,
    Ir229,
    Ir233,
}

pub(super) fn designation(
    kind: BasicType,
    intermediate: u8,
    rest: &[u8],
) -> Result<(Set, &[u8]), BasicError> {
    let (set, tail) = match (intermediate, rest) {
        (b'$', [b'@', tail @ ..]) => (Set::Ir42, tail),
        (b'$', [b'A', tail @ ..]) => (Set::Ir58, tail),
        (b'$', [b'B', tail @ ..]) => (Set::Ir87, tail),
        (b'$', [b'(', b'C', tail @ ..]) => (Set::Ir149, tail),
        (b'$', [b'(', b'D', tail @ ..]) => (Set::Ir159, tail),
        (b'$', [b'(', b'E', tail @ ..]) => (Set::Ir165, tail),
        (b'$', [b'(', b'O', tail @ ..]) => (Set::Ir228, tail),
        (b'$', [b'(', b'P', tail @ ..]) => (Set::Ir229, tail),
        (b'$', [b'(', b'Q', tail @ ..]) => (Set::Ir233, tail),
        (b'&', [b'@', 0x1b, b'$', b'B', tail @ ..]) => (Set::Ir168, tail),
        (b'$', [] | [b'(']) => return Err(INVALID),
        (b'&', prefix) if b"@\x1b$B".starts_with(prefix) => return Err(INVALID),
        _ => return Err(BasicError::UnsupportedRepertoire),
    };
    if !matches!(set, Set::Ir87 | Set::Ir165 | Set::Ir168)
        && !matches!(
            kind,
            BasicType::GraphicString | BasicType::GeneralString | BasicType::ObjectDescriptor
        )
    {
        return Err(INVALID);
    }
    Ok((set, tail))
}

impl Set {
    pub(super) fn assigned(self, row: u8, col: u8) -> bool {
        match self {
            Self::Ir58 => return gb2312(row, col),
            Self::Ir165 => return gb2312(row, col) || ir165_additions(row, col),
            Self::Ir149 => return korean(row, col),
            Self::Ir159 => return japanese_supplement(row, col),
            Self::Ir228 | Self::Ir233 => return x0213_plane_one(row, col, self == Self::Ir233),
            Self::Ir229 => {
                return match row {
                    0x21 | 0x23..=0x25 | 0x28 | 0x2c..=0x2f | 0x6e..=0x7d => {
                        (0x21..=0x7e).contains(&col)
                    }
                    0x7e => (0x21..=0x76).contains(&col),
                    _ => false,
                };
            }
            Self::Ir42 | Self::Ir87 | Self::Ir168 => (),
        }
        match row {
            0x21 | 0x30..=0x4e | 0x50..=0x73 => (0x21..=0x7e).contains(&col),
            0x22 if self == Self::Ir42 => (0x21..=0x2e).contains(&col),
            0x22 => {
                matches!(col, 0x21..=0x2e | 0x3a..=0x41 | 0x4a..=0x50 | 0x5c..=0x6a | 0x72..=0x79 | 0x7e)
            }
            0x23 => col.is_ascii_alphanumeric(),
            0x24 => (0x21..=0x73).contains(&col),
            0x25 => (0x21..=0x76).contains(&col),
            0x26 => matches!(col, 0x21..=0x38 | 0x41..=0x58),
            0x27 => matches!(col, 0x21..=0x41 | 0x51..=0x71),
            0x28 if self != Self::Ir42 => (0x21..=0x40).contains(&col),
            0x4f => (0x21..=0x53).contains(&col),
            // IR 168 adds section 84, positions 05 and 06 to IR 87.
            0x74 if self != Self::Ir42 => {
                matches!(col, 0x21..=0x24) || (self == Self::Ir168 && matches!(col, 0x25 | 0x26))
            }
            _ => false,
        }
    }
}

// Shared plane-one chart, with the ten cells listed in IR 233 attachment B
// excluded from the 2000 edition. The wire is preserved, not transcoded.
fn x0213_plane_one(row: u8, col: u8, amended: bool) -> bool {
    if !(0x21..=0x7e).contains(&row) || !(0x21..=0x7e).contains(&col) {
        return false;
    }
    match (row, col) {
        (0x24, 0x7c..=0x7e)
        | (0x28, 0x5f..=0x66 | 0x7d..=0x7e)
        | (0x2c, 0x74..=0x7c)
        | (0x2d, 0x58..=0x5e | 0x70..=0x72 | 0x74..=0x77 | 0x7a..=0x7c) => false,
        (0x2e, 0x21) | (0x2f, 0x7e) | (0x4f, 0x54 | 0x7e) | (0x74, 0x27) | (0x7e, 0x7a..=0x7e) => {
            amended
        }
        _ => true,
    }
}

// IR 159 (JIS X 0212-1990) is a separate repertoire, not a revision of IR 87.
fn japanese_supplement(row: u8, col: u8) -> bool {
    match row {
        0x22 => matches!(col, 0x2f..=0x39 | 0x42..=0x44 | 0x6b..=0x71),
        0x26 => matches!(col, 0x61..=0x65 | 0x67 | 0x69..=0x6a | 0x6c | 0x71..=0x7c),
        0x27 => matches!(col, 0x42..=0x4e | 0x72..=0x7e),
        0x29 => {
            matches!(col, 0x21..=0x22 | 0x24 | 0x26 | 0x28..=0x29 | 0x2b..=0x2d | 0x2f..=0x30 | 0x41..=0x50)
        }
        0x2a => matches!(col, 0x21..=0x38 | 0x3a..=0x77),
        0x2b => matches!(col, 0x21..=0x3b | 0x3d..=0x43 | 0x45..=0x77),
        0x30..=0x6c => (0x21..=0x7e).contains(&col),
        0x6d => (0x21..=0x63).contains(&col),
        _ => false,
    }
}

// IR 58 (GB 2312-80), sheets 3.191–205. These occupied positions are
// also present in IR 165; this does not assert identical glyphs or mappings.
fn gb2312(row: u8, col: u8) -> bool {
    match row {
        0x21 | 0x23 | 0x30..=0x56 | 0x58..=0x77 => (0x21..=0x7e).contains(&col),
        0x22 => matches!(col, 0x31..=0x62 | 0x65..=0x6e | 0x71..=0x7c),
        0x24 => (0x21..=0x73).contains(&col),
        0x25 => (0x21..=0x76).contains(&col),
        0x26 => matches!(col, 0x21..=0x38 | 0x41..=0x58),
        0x27 => matches!(col, 0x21..=0x41 | 0x51..=0x71),
        0x28 => matches!(col, 0x21..=0x3a | 0x45..=0x69),
        0x29 => (0x24..=0x6f).contains(&col),
        0x57 => (0x21..=0x79).contains(&col),
        _ => false,
    }
}

// Corrected IR 165 charts (1994). Rows 88–89 remain reserved.
fn ir165_additions(row: u8, col: u8) -> bool {
    match row {
        0x26 => (0x5c..=0x71).contains(&col),
        0x28 => (0x3b..=0x40).contains(&col),
        0x2a | 0x2c..=0x2d | 0x2f | 0x7a..=0x7e => (0x21..=0x7e).contains(&col),
        0x2b => (0x21..=0x40).contains(&col),
        0x2e => (0x21..=0x7c).contains(&col),
        _ => false,
    }
}

// IR 149 (KS C 5601-1987), sheets 3.469–483. The two local-use rows
// (41 and 94) have no assigned characters for information interchange.
fn korean(row: u8, col: u8) -> bool {
    match row {
        0x21 | 0x23 | 0x24 | 0x29 | 0x30..=0x48 | 0x4a..=0x7d => (0x21..=0x7e).contains(&col),
        0x22 => (0x21..=0x65).contains(&col),
        0x25 => matches!(col, 0x21..=0x2a | 0x30..=0x39 | 0x41..=0x58 | 0x61..=0x78),
        0x26 => (0x21..=0x64).contains(&col),
        0x27 => (0x21..=0x6f).contains(&col),
        0x28 => matches!(col, 0x21..=0x24 | 0x26 | 0x28..=0x2f | 0x31..=0x7e),
        0x2a => (0x21..=0x73).contains(&col),
        0x2b => (0x21..=0x76).contains(&col),
        0x2c => matches!(col, 0x21..=0x41 | 0x51..=0x71),
        _ => false,
    }
}
