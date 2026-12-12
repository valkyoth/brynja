//! Primary control sets in the registered-string profile (X.690 Table 3).

use super::{Adjacent, BasicError, BasicType, GeneralStringProfile, INVALID, Pending};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Set {
    chart: Chart,
    profile: Option<GeneralStringProfile>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Chart {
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
    pub(super) fn initial(kind: BasicType, profile: Option<GeneralStringProfile>) -> Self {
        let chart = match kind {
            BasicType::GeneralString | BasicType::VideotexString => Chart::Ir1,
            BasicType::TeletexString => Chart::Ir106,
            _ => Chart::Absent,
        };
        Self { chart, profile }
    }

    pub(super) fn ir135(profile: Option<GeneralStringProfile>) -> Self {
        Self {
            chart: Chart::Ir135,
            profile,
        }
    }

    pub(super) fn private_iso6429(self) -> bool {
        self.profile.is_some_and(|p| p.private_iso6429)
    }

    pub(super) fn absent() -> Self {
        Self {
            chart: Chart::Absent,
            profile: None,
        }
    }

    pub(super) fn is_ir135(self) -> bool {
        self.chart == Chart::Ir135
    }

    pub(super) fn is_ir106(self) -> bool {
        self.chart == Chart::Ir106
    }

    // T.101 assigns APB at the same position. Moving a displayed cursor
    // does not insert the BS character used in a national-set overstrike.
    pub(super) fn is_backspace(self, octet: u8) -> bool {
        octet == 0x08
            && matches!(
                self.chart,
                Chart::Ir1
                    | Chart::Ir7
                    | Chart::Ir26
                    | Chart::Ir36
                    | Chart::Ir74
                    | Chart::Ir106
                    | Chart::Ir130
                    | Chart::Ir140
            )
    }

    pub(super) fn locking_shifts(self) -> bool {
        matches!(
            self.chart,
            Chart::Ir1
                | Chart::Ir26
                | Chart::Ir36
                | Chart::Ir74
                | Chart::Ir106
                | Chart::Ir132
                | Chart::Ir134
                | Chart::Ir135
                | Chart::Ir140
        )
    }

    // Both NATS registrations assign SCD at 0/12 and ECD at 0/11.
    // Other primary sets can use the same bytes as standalone controls.
    pub(super) fn starts_instruction(self, octet: u8) -> bool {
        octet == 0x0c && matches!(self.chart, Chart::Ir7 | Chart::Ir26)
    }

    // IR 7 sheet 4.12 / IR 26 sheet 4.17: unnumbered, non-locking
    // "other" graphic set. Not SS2 just because IR 36 uses this position.
    pub(super) fn super_shift(self, byte: u8) -> bool {
        byte == 0x1c && matches!(self.chart, Chart::Ir7 | Chart::Ir26)
    }

    // These controls invoke an already designated set; the ordinary
    // GeneralString starting state has neither G2 nor G3.
    pub(super) fn single_shift(self, byte: u8) -> Option<SingleShift> {
        match (self.chart, byte) {
            (Chart::Ir36, 0x1c)
            | (Chart::Ir106 | Chart::Ir140 | Chart::Ir132 | Chart::Ir134 | Chart::Ir135, 0x19) => {
                Some(SingleShift::G2)
            }
            (Chart::Ir106 | Chart::Ir132 | Chart::Ir134 | Chart::Ir135, 0x1d) => {
                Some(SingleShift::G3)
            }
            _ => None,
        }
    }

    pub(super) fn consume(
        self,
        octet: u8,
        rest: &[u8],
        pending: Pending,
        previous: Adjacent,
        graphics: super::c1::GraphicContext,
    ) -> Result<&[u8], BasicError> {
        match (self.chart, octet) {
            // IR 74 p. 7 delegates CEX to JIS C 6225. Admit only
            // the six parameterless pairs used with JIS X 0208:1990 in
            // JAPAN/MARC. Never consume a free-form parameter suffix.
            (Chart::Ir74, 0x1c) if pending == Pending::None
                && self.profile.is_some_and(|profile| profile.japan_marc_cex)
                && graphics.invokes_registered_g0(super::G0::Multibyte(super::multibyte::Set::Ir168)) => {
                match rest {
                    [0x4e..=0x53, tail @ ..] => Ok(tail),
                    _ => Err(BasicError::UnsupportedRepertoire),
                }
            }
            (Chart::Ir134, 0x1f) if pending == Pending::None => {
                self.profile.ok_or(BasicError::UnsupportedRepertoire)?.address(rest)
            }
            // IR 134 sheet 4.95: repeat the preceding graphic, not a byte
            // of a control or an unfinished character. Preserve, never expand.
            (Chart::Ir134, 0x12) if pending == Pending::None
                && previous.is_graphic() => match rest {
                    [0x40..=0x7f, tail @ ..] => Ok(tail),
                    _ => Err(BasicError::UnsupportedRepertoire),
                },
            // T.101 I: APS and NSR use columns 4–7. T.101 III: APS uses
            // columns 2–7 or 10–15. Never perform terminal recovery.
            (Chart::Ir132, 0x1c | 0x1f) | (Chart::Ir135, 0x1c) if pending == Pending::None => {
                let [row, col, tail @ ..] = rest else {
                    return Err(BasicError::UnsupportedRepertoire);
                };
                let valid = |b| match self.chart {
                    Chart::Ir132 => matches!(b, 0x40..=0x7f),
                    _ => matches!(b, 0x20..=0x7f | 0xa0..=0xff),
                };
                if valid(*row) && valid(*col) {
                    Ok(tail)
                } else {
                    Err(BasicError::UnsupportedRepertoire)
                }
            }
            (Chart::Ir1, 0x08..=0x0d) | (Chart::Ir106, 0x08 | 0x0a | 0x0c | 0x0d | 0x1a) => {
                pending.control().map(|()| rest)
            }
            // X.680 Table 8; ECMA-35 §6.4.2. An assigned transmission or
            // device control is a character. There is no transport frame
            // inside a DER value: DLE cannot quote ESC, CAN cannot erase a
            // prefix, NUL and EM cannot truncate it. IR 140 replaces EM by SS2.
            (Chart::Ir1 | Chart::Ir7 | Chart::Ir26 | Chart::Ir36 | Chart::Ir74 | Chart::Ir130 | Chart::Ir140,
                0..=6 | 16..=24 | 26)
            | (Chart::Ir1 | Chart::Ir7 | Chart::Ir26 | Chart::Ir36 | Chart::Ir74 | Chart::Ir130, 25)
            | (Chart::Ir1, 0x07 | 0x1c..=0x1f) if pending == Pending::None => Ok(rest),
            // Newspaper sheets 4.10–13 and 4.15–17: FO, QL, KW, QC, QR
            // and JY take no operand. Preserve KW; do not delete any text.
            (Chart::Ir7 | Chart::Ir26, 7..=10 | 13 | 29..=31)
            // Upper/lower rail in IR 7. Only IR 26 uses 0E/0F as shifts.
            | (Chart::Ir7, 14..=15)
            | (Chart::Ir48, 0x1d | 0x1e)
            | (Chart::Ir36 | Chart::Ir74, 7..=13 | 0x1d..=0x1f)
            | (Chart::Ir130 | Chart::Ir140, 7..=13 | 0x1c..=0x1f)
            | (Chart::Ir132 | Chart::Ir135, 7..=13 | 24 | 30)
            | (Chart::Ir135, 26)
            | (Chart::Ir134, 0 | 8..=13 | 17 | 20 | 24 | 30)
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
            b'@' => Chart::Ir1,
            b'A' => Chart::Ir7,
            b'B' => Chart::Ir48,
            b'C' => Chart::Ir26,
            b'D' => Chart::Ir36,
            b'E' => Chart::Ir106,
            b'F' => Chart::Ir74,
            b'G' => Chart::Ir104,
            b'H' => Chart::Ir130,
            b'I' => Chart::Ir132,
            b'J' => Chart::Ir134,
            b'K' => Chart::Ir135,
            b'L' => Chart::Ir140,
            _ => return Err(BasicError::UnsupportedRepertoire),
        };
        if self.chart == next {
            return Err(INVALID);
        }
        Ok((
            Self {
                chart: next,
                ..self
            },
            rest,
        ))
    }

    pub(super) fn replace_for_replay(self, bytes: &[u8]) -> Result<(Self, &[u8]), BasicError> {
        let (next, rest) = self.designation(bytes)?;
        // The enclosing definition or reset decoder checks actual use in its live slots.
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
        graphics: super::c1::GraphicContext,
    ) -> Result<(Self, &[u8]), BasicError> {
        let (next, rest) = self.designation(bytes)?;
        // ECMA-35 §8.5.1: designation also invokes C0. X.690 §11.4:
        // require immediate use before accepting the change.
        let (&first, tail) = rest.split_first().ok_or(INVALID)?;
        // ECMA-35 §6.4.2 assigns ESC to every primary set, not just IR 104.
        // Replay the complete graphic/C1 designation (including revision
        // prefixes) with the live registers. Do not admit unused C0 chains.
        if (next.is_ir135() && first == 0x1f) // replay once, including the reset suffix
            || next.starts_instruction(first)
            || next.super_shift(first)
            || (next.locking_shifts() && matches!(first, 0x0e | 0x0f))
            || matches!(rest, [0x1b, b'(' | b'-' | b'$' | b'"' | b'&' | b'~', ..])
        {
            return Ok((next, rest));
        }
        next.consume(first, tail, Pending::None, previous, graphics)?;
        // The admitted first control still has to take effect. In particular,
        // BACKSPACE can change the meaning of an adjacent national graphic.
        Ok((next, rest))
    }
}
