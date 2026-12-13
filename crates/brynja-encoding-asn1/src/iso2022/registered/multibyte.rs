//! Registered multibyte graphic sets invoked in GL.

use super::{INVALID, RegisteredError, RegisteredKind};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Set {
    Ir42,
    Ir58,
    Ir87,
    Ir149,
    Ir159,
    Ir165,
    Ir168,
    Ir169,
    Ir171,
    Ir172,
    Ir183,
    Ir184,
    Ir185,
    Ir186,
    Ir187,
    Ir202,
    Ir228,
    Ir229,
    Ir233,
}

pub(super) fn designation(
    kind: RegisteredKind,
    intermediate: u8,
    rest: &[u8],
) -> Result<(Set, &[u8]), RegisteredError> {
    let (set, tail) = match (intermediate, rest) {
        (b'$', [b'@', tail @ ..]) => (Set::Ir42, tail),
        (b'$', [b'A', tail @ ..]) => (Set::Ir58, tail),
        (b'$', [b'B', tail @ ..]) => (Set::Ir87, tail),
        (b'$', [b'(', b'C', tail @ ..]) => (Set::Ir149, tail),
        (b'$', [b'(', b'D', tail @ ..]) => (Set::Ir159, tail),
        (b'$', [b'(', b'E', tail @ ..]) => (Set::Ir165, tail),
        (b'$', [b'(', b'F', tail @ ..]) => (Set::Ir169, tail),
        (b'$', [b'(', b'G', tail @ ..]) => (Set::Ir171, tail),
        (b'$', [b'(', b'H', tail @ ..]) => (Set::Ir172, tail),
        (b'$', [b'(', b'I', tail @ ..]) => (Set::Ir183, tail),
        (b'$', [b'(', b'J', tail @ ..]) => (Set::Ir184, tail),
        (b'$', [b'(', b'K', tail @ ..]) => (Set::Ir185, tail),
        (b'$', [b'(', b'L', tail @ ..]) => (Set::Ir186, tail),
        (b'$', [b'(', b'M', tail @ ..]) => (Set::Ir187, tail),
        (b'$', [b'(', b'N', tail @ ..]) => (Set::Ir202, tail),
        (b'$', [b'(', b'O', tail @ ..]) => (Set::Ir228, tail),
        (b'$', [b'(', b'P', tail @ ..]) => (Set::Ir229, tail),
        (b'$', [b'(', b'Q', tail @ ..]) => (Set::Ir233, tail),
        (b'&', [b'@', 0x1b, b'$', b'B', tail @ ..]) => (Set::Ir168, tail),
        (b'$', [] | [b'(']) => return Err(INVALID),
        (b'&', prefix) if b"@\x1b$B".starts_with(prefix) => return Err(INVALID),
        _ => return Err(RegisteredError::UnsupportedRepertoire),
    };
    if !matches!(set, Set::Ir87 | Set::Ir165 | Set::Ir168)
        && !matches!(
            kind,
            RegisteredKind::GraphicString
                | RegisteredKind::GeneralString
                | RegisteredKind::ObjectDescriptor
        )
    {
        return Err(INVALID);
    }
    Ok((set, tail))
}

impl Set {
    pub(super) fn consume_pair(
        self,
        row: u8,
        col: u8,
        rest: &[u8],
    ) -> Result<&[u8], RegisteredError> {
        // IR 169 indicators are suffixes, never standalone cells.
        if self == Self::Ir169 && row == 0x23 && (0x21..=0x33).contains(&col) {
            return Err(RegisteredError::UnsupportedRepertoire);
        }
        if !self.direct_graphic(row, col) {
            return Err(INVALID);
        }
        if self == Self::Ir169 {
            super::bliss::suffix(row, col, rest)
        } else {
            Ok(rest)
        }
    }

    fn direct_graphic(self, row: u8, col: u8) -> bool {
        match self {
            Self::Ir58 => return gb2312(row, col),
            Self::Ir165 => return gb2312(row, col) || ir165_additions(row, col),
            Self::Ir149 => return korean(row, col),
            Self::Ir159 => return japanese_supplement(row, col),
            Self::Ir169 => {
                return match row {
                    0x21 => matches!(col, 0x21..=0x28 | 0x30..=0x39),
                    0x30..=0x47 => (0x21..=0x7e).contains(&col),
                    0x48 => (0x21..=0x2b).contains(&col),
                    _ => false,
                };
            }
            Self::Ir202 => return kps_1997(row, col),
            Self::Ir171 => return cns_first(row, col),
            Self::Ir172 => return cns_through(row, col, (0x72, 0x44)),
            Self::Ir183 => return cns_through(row, col, (0x62, 0x46)),
            Self::Ir184 => return cns_through(row, col, (0x6e, 0x5c)),
            Self::Ir185 => return cns_through(row, col, (0x7c, 0x51)),
            Self::Ir186 => return cns_through(row, col, (0x64, 0x7a)),
            Self::Ir187 => return cns_through(row, col, (0x66, 0x55)),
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

// One-based coordinates as printed in IR 202, pages 4–15 (KPS 9566-97).
// Its local-use cells are expressly excluded from information interchange.
fn kps_1997(row: u8, col: u8) -> bool {
    let (Some(row @ 1..=94), Some(col @ 1..=94)) = (row.checked_sub(32), col.checked_sub(32))
    else {
        return false;
    };
    match row {
        1 | 10 => col <= 83,
        2 | 8 | 16..=43 | 45..=93 => true,
        3 => matches!(col,16..=25 | 33..=58 | 65..=90),
        4 => matches!(col,1..=65 | 72..=77),
        5 => matches!(col,1..=33 | 49..=81),
        6 => matches!(col,1..=24 | 33..=56 | 65..=74 | 81..=90),
        7 => matches!(col,1..=30 | 33..=46 | 49..=62 | 64..=78 | 80..=94),
        9 => col <= 68,
        11 => col <= 86,
        12 => col <= 64,
        44 | 94 => col <= 47,
        _ => false,
    }
}

// IR 171 leaves gaps between symbols, radicals, control pictures and
// common ideographs. Control pictures are graphics, not control functions.
fn cns_first(row: u8, col: u8) -> bool {
    let last = match row {
        0x21 | 0x22 | 0x24 | 0x27 | 0x28 | 0x44..=0x7c => 0x7e,
        0x23 => 0x4e,
        0x25 => 0x70,
        0x26 => 0x3e,
        0x29 => 0x39,
        0x42 => 0x41,
        0x7d => 0x4b,
        _ => return false,
    };
    (0x21..=last).contains(&col)
}

// Planes 2–7 fill consecutive chart positions. Validate both GL bytes
// before comparing with the last assigned pair; a pair is not an integer
// interval containing the intervening control or high bytes.
fn cns_through(row: u8, col: u8, last: (u8, u8)) -> bool {
    (0x21..=0x7e).contains(&row) && (0x21..=0x7e).contains(&col) && (row, col) <= last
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
