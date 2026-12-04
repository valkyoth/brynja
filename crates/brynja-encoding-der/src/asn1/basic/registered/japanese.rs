//! JIS C 6226-1983 and JIS X 0208-1990 assigned graphic positions in GL.

use super::{BasicError, INVALID};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Edition {
    Ir87,
    Ir168,
}

pub(super) fn designation(intermediate: u8, rest: &[u8]) -> Result<(Edition, &[u8]), BasicError> {
    let (edition, suffix): (_, &[u8]) = match intermediate {
        b'$' => (Edition::Ir87, b"B"),
        b'&' => (Edition::Ir168, b"@\x1b$B"),
        _ => return Err(BasicError::UnsupportedRepertoire),
    };
    match rest.strip_prefix(suffix) {
        Some(rest) => Ok((edition, rest)),
        None if suffix.starts_with(rest) => Err(INVALID),
        None => Err(BasicError::UnsupportedRepertoire),
    }
}

impl Edition {
    pub(super) fn assigned(self, row: u8, col: u8) -> bool {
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
