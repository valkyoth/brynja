//! Primary control sets in the registered-string profile (X.690 Table 3).

use super::{Adjacent, BasicError, BasicType, INVALID, Pending};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Set {
    Absent,
    Ir1,
    Ir7,
    Ir26,
    Ir36,
    Ir48,
    Ir74,
    Ir104,
    Ir106,
    Ir130,
    Ir132,
    Ir134,
    Ir135,
    Ir140,
}

#[derive(Clone, Copy)]
pub(super) enum SingleShift {
    G2,
    G3,
}

impl Set {
    pub(super) fn initial(kind: BasicType) -> Self {
        match kind {
            BasicType::GeneralString | BasicType::VideotexString => Self::Ir1,
            BasicType::TeletexString => Self::Ir106,
            _ => Self::Absent,
        }
    }

    // T.101 assigns APB at the same position. Moving a displayed cursor
    // does not insert the BS character used in a national-set overstrike.
    pub(super) fn is_backspace(self, octet: u8) -> bool {
        octet == 0x08
            && matches!(
                self,
                Self::Ir1
                    | Self::Ir7
                    | Self::Ir26
                    | Self::Ir36
                    | Self::Ir74
                    | Self::Ir106
                    | Self::Ir130
                    | Self::Ir140
            )
    }

    pub(super) fn locking_shifts(self) -> bool {
        matches!(
            self,
            Self::Ir1
                | Self::Ir26
                | Self::Ir36
                | Self::Ir74
                | Self::Ir106
                | Self::Ir132
                | Self::Ir134
                | Self::Ir135
                | Self::Ir140
        )
    }

    // Both NATS registrations assign SCD at 0/12 and ECD at 0/11.
    // Other primary sets can use the same bytes as standalone controls.
    pub(super) fn starts_instruction(self, octet: u8) -> bool {
        octet == 0x0c && matches!(self, Self::Ir7 | Self::Ir26)
    }

    // These controls invoke an already designated set; the ordinary
    // GeneralString starting state has neither G2 nor G3.
    pub(super) fn single_shift(self, byte: u8) -> Option<SingleShift> {
        match (self, byte) {
            (Self::Ir36, 0x1c) | (Self::Ir140 | Self::Ir132 | Self::Ir134 | Self::Ir135, 0x19) => {
                Some(SingleShift::G2)
            }
            (Self::Ir132 | Self::Ir134 | Self::Ir135, 0x1d) => Some(SingleShift::G3),
            _ => None,
        }
    }

    pub(super) fn consume(
        self,
        octet: u8,
        rest: &[u8],
        pending: Pending,
        previous: Adjacent,
    ) -> Result<&[u8], BasicError> {
        match (self, octet) {
            // IR 134 sheet 4.95: repeat the preceding graphic, not a byte
            // of a control or an unfinished character. Preserve, never expand.
            (Self::Ir134, 0x12) if pending == Pending::None
                && previous.is_graphic() => match rest {
                    [0x40..=0x7f, tail @ ..] => Ok(tail),
                    _ => Err(BasicError::UnsupportedRepertoire),
                },
            (Self::Ir135, 0x1f) if pending == Pending::None => super::ir108::ir135_suffix(rest),
            // T.101 I: APS and NSR use columns 4–7. T.101 III: APS uses
            // columns 2–7 or 10–15. Never perform terminal recovery.
            (Self::Ir132, 0x1c | 0x1f) | (Self::Ir135, 0x1c) if pending == Pending::None => {
                let [row, col, tail @ ..] = rest else {
                    return Err(BasicError::UnsupportedRepertoire);
                };
                let valid = |b| match self {
                    Self::Ir132 => matches!(b, 0x40..=0x7f),
                    _ => matches!(b, 0x20..=0x7f | 0xa0..=0xff),
                };
                if valid(*row) && valid(*col) {
                    Ok(tail)
                } else {
                    Err(BasicError::UnsupportedRepertoire)
                }
            }
            (Self::Ir1, 0x08..=0x0d) | (Self::Ir106, 0x08 | 0x0a | 0x0c | 0x0d | 0x1a) => {
                pending.control().map(|()| rest)
            }
            // BEL and the four information separators are standalone controls,
            // not shifts, modifiers or terminators for an unfinished character.
            (Self::Ir1, 0x07 | 0x1c..=0x1f) if pending == Pending::None => Ok(rest),
            // Newspaper sheets 4.10–13 and 4.15–17: FO, QL, KW, QC, QR
            // and JY take no operand. Preserve KW; do not delete any text.
            (Self::Ir7 | Self::Ir26, 7..=10 | 13 | 24 | 29..=31)
            // Upper/lower rail in IR 7, versus FONT 1–3 in IR 26.
            // Only IR 26 uses 0E/0F as real invocation controls.
            | (Self::Ir7, 14..=15)
            | (Self::Ir26, 17..=19)
            | (Self::Ir48, 0x1d | 0x1e)
            | (Self::Ir36 | Self::Ir74, 7..=13 | 0x1d..=0x1f)
            | (Self::Ir130 | Self::Ir140, 7..=13 | 0x1c..=0x1f)
            | (Self::Ir132 | Self::Ir135, 7..=13 | 24 | 30)
            | (Self::Ir135, 26)
            | (Self::Ir134, 0 | 8..=13 | 17 | 20 | 24 | 30)
                if pending == Pending::None =>
            {
                Ok(rest)
            }
            _ => Err(BasicError::UnsupportedRepertoire),
        }
    }

    fn designation(self, bytes: &[u8]) -> Result<(Self, &[u8]), BasicError> {
        let (&selector, rest) = bytes.split_first().ok_or(INVALID)?;
        let next = match selector {
            b'@' => Self::Ir1,
            b'A' => Self::Ir7,
            b'B' => Self::Ir48,
            b'C' => Self::Ir26,
            b'D' => Self::Ir36,
            b'E' => Self::Ir106,
            b'F' => Self::Ir74,
            b'G' => Self::Ir104,
            b'H' => Self::Ir130,
            b'I' => Self::Ir132,
            b'J' => Self::Ir134,
            b'K' => Self::Ir135,
            b'L' => Self::Ir140,
            _ => return Err(BasicError::UnsupportedRepertoire),
        };
        if self == next {
            return Err(INVALID);
        }
        Ok((next, rest))
    }

    pub(super) fn replace_after_reset(self, bytes: &[u8]) -> Result<(Self, &[u8]), BasicError> {
        let (next, rest) = self.designation(bytes)?;
        // The reset decoder checks the actual first use in the live slots.
        // ESC may start a designation or lock, but not another unused C0 change.
        match rest {
            [0x00..=0x1a | 0x1c..=0x1f, ..]
            | [
                0x1b,
                b'(' | b'-' | b'$' | b'"' | b'&' | b'n' | b'o' | b'|' | b'}' | b'~',
                ..,
            ] => Ok((next, rest)),
            _ => Err(INVALID),
        }
    }

    pub(super) fn replace(
        self,
        bytes: &[u8],
        previous: Adjacent,
    ) -> Result<(Self, &[u8]), BasicError> {
        let (next, rest) = self.designation(bytes)?;
        // ECMA-35 §8.5.1: designation also invokes C0. X.690 §11.4:
        // require immediate use before accepting the change.
        let (&first, tail) = rest.split_first().ok_or(INVALID)?;
        // ECMA-35 §6.4.2 assigns ESC to every primary set, not just IR 104.
        // Replay the complete graphic/C1 designation (including revision
        // prefixes) with the live registers. Do not admit unused C0 chains.
        if (next == Self::Ir135 && first == 0x1f) // replay once, including the reset suffix
            || next.starts_instruction(first)
            || (next.locking_shifts() && matches!(first, 0x0e | 0x0f))
            || matches!(rest, [0x1b, b'(' | b'-' | b'$' | b'"' | b'&', ..])
        {
            return Ok((next, rest));
        }
        next.consume(first, tail, Pending::None, previous)?;
        // The admitted first control still has to take effect. In particular,
        // BACKSPACE can change the meaning of an adjacent national graphic.
        Ok((next, rest))
    }
}
