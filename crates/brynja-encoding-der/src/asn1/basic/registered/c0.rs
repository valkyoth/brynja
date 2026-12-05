//! Primary control sets in the registered-string profile (X.690 Table 3).

use super::{BasicError, BasicType, INVALID, Pending};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Set {
    Absent,
    Ir1,
    Ir106,
}

impl Set {
    pub(super) fn initial(kind: BasicType) -> Self {
        match kind {
            BasicType::GeneralString | BasicType::VideotexString => Self::Ir1,
            BasicType::TeletexString => Self::Ir106,
            _ => Self::Absent,
        }
    }

    pub(super) fn consume(self, octet: u8, pending: Pending) -> Result<(), BasicError> {
        match (self, octet) {
            (Self::Ir1, 0x08..=0x0d) | (Self::Ir106, 0x08 | 0x0a | 0x0c | 0x0d | 0x1a) => {
                pending.control()
            }
            // BEL and the four information separators are standalone controls,
            // not shifts, modifiers or terminators for an unfinished character.
            (Self::Ir1, 0x07 | 0x1c..=0x1f) if pending == Pending::None => Ok(()),
            _ => Err(BasicError::UnsupportedRepertoire),
        }
    }

    pub(super) fn replace(self, bytes: &[u8]) -> Result<(Self, &[u8]), BasicError> {
        let (&selector, rest) = bytes.split_first().ok_or(INVALID)?;
        let next = match selector {
            b'@' => Self::Ir1,
            b'E' => Self::Ir106,
            _ => return Err(BasicError::UnsupportedRepertoire),
        };
        if self == next {
            return Err(INVALID);
        }
        // ECMA-35 §8.5.1: designation also invokes C0. X.690 §11.4:
        // require immediate use before accepting the change.
        let (&first, remaining) = rest.split_first().ok_or(INVALID)?;
        next.consume(first, Pending::None)?;
        Ok((next, remaining))
    }
}
