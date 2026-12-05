//! Supplementary controls: the same octet can mean different things in each set.

use super::{BasicError, BasicType, INVALID, Pending, ir73};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Set {
    Absent,
    Ir73,
    Ir107,
}

impl Set {
    pub(super) fn initial(kind: BasicType) -> Self {
        match kind {
            BasicType::VideotexString => Self::Ir73,
            BasicType::TeletexString => Self::Ir107,
            _ => Self::Absent,
        }
    }

    pub(super) fn consume(
        self,
        first: u8,
        rest: &[u8],
        pending: Pending,
    ) -> Result<&[u8], BasicError> {
        match (self, first) {
            (Self::Ir73, _) if pending == Pending::None => ir73::consume(first, rest),
            (Self::Ir107, 0x8b | 0x8c) => {
                pending.control()?;
                Ok(rest)
            }
            (Self::Ir107, 0x9b) if pending == Pending::None => ir107_sequence(rest),
            _ => Err(BasicError::UnsupportedRepertoire),
        }
    }

    pub(super) fn replace(
        self,
        bytes: &[u8],
        kind: BasicType,
        pending: Pending,
    ) -> Result<(Self, &[u8]), BasicError> {
        let (&selector, rest) = bytes.split_first().ok_or(INVALID)?;
        let next = match selector {
            b'A' => Self::Ir73,
            b'H' => Self::Ir107,
            _ => return Err(BasicError::UnsupportedRepertoire),
        };
        if kind != BasicType::GeneralString || self == next {
            return Err(INVALID);
        }
        if pending != Pending::None {
            return Err(BasicError::UnsupportedRepertoire);
        }
        // ECMA-35 §8.5.2: no separate invocation after C1 designation.
        let (&first, rest) = rest.split_first().ok_or(INVALID)?;
        Ok((next, next.consume(first, rest, Pending::None)?))
    }
}

// T.61 §§3.3.3.4 and 4.2.4.2: basic functions with one explicit digit.
// Consume the exact command, not a prefix up to an arbitrary terminal byte.
fn ir107_sequence(rest: &[u8]) -> Result<&[u8], BasicError> {
    match rest {
        [b'0' | b'4', b'm', tail @ ..]
        | [b'0' | b'1', b' ', b'J', tail @ ..]
        | [b'0', b' ', b'K', tail @ ..]
        | [b'0'..=b'3', b' ', b'L', tail @ ..] => Ok(tail),
        _ => Err(BasicError::UnsupportedRepertoire),
    }
}
