//! Primary control sets in the registered-string profile (X.690 Table 3).

use super::{
    Adjacent, GeneralStringProfile, MALFORMED as INVALID, Pending, RegisteredError, RegisteredKind,
};

#[derive(Clone, Copy, PartialEq, Eq)]
/// Active primary control set.
pub struct Set {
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
/// Target of a non-locking shift.
pub enum SingleShift {
    /// Invoke graphic register two for one character.
    G2,
    /// Invoke graphic register three for one character.
    G3,
}

impl Set {
    pub(super) fn initial(kind: RegisteredKind, profile: Option<GeneralStringProfile>) -> Self {
        let chart = match kind {
            RegisteredKind::GeneralString | RegisteredKind::VideotexString => Chart::Ir1,
            RegisteredKind::TeletexString => Chart::Ir106,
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
        self.profile.is_some_and(|p| p.allows_private_iso6429())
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

    /// Whether positions 0/14 and 0/15 perform locking shifts.
    pub fn locking_shifts(self) -> bool {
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
    /// Whether this byte temporarily switches to the other graphic set.
    pub fn super_shift(self, byte: u8) -> bool {
        byte == 0x1c && matches!(self.chart, Chart::Ir7 | Chart::Ir26)
    }

    // These controls invoke an already designated set; the ordinary
    // GeneralString starting state has neither G2 nor G3.
    /// Which register to invoke for the next character, if any.
    pub fn single_shift(self, byte: u8) -> Option<SingleShift> {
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

    pub(super) fn consume<'a>(
        self,
        octet: u8,
        rest: &'a [u8],
        pending: Pending,
        previous: Adjacent,
        graphics: super::c1::GraphicContext<impl super::Graphics>,
        japanese: &mut super::jis::State,
    ) -> Result<&'a [u8], RegisteredError> {
        if self.chart == Chart::Ir74 && octet == 0x1c && pending == Pending::NONE {
            let profile = self.profile.ok_or(RegisteredError::UnsupportedRepertoire)?;
            return japanese.consume(profile.cex, graphics, rest);
        }
        self.simple(octet, rest, pending, previous)
    }

    fn simple(
        self,
        octet: u8,
        rest: &[u8],
        pending: Pending,
        previous: Adjacent,
    ) -> Result<&[u8], RegisteredError> {
        match (self.chart, octet) {
            (Chart::Ir134, 0x1f) if pending == Pending::NONE => {
                self.profile.ok_or(RegisteredError::UnsupportedRepertoire)?.address(rest)
            }
            // IR 134 sheet 4.95: repeat the preceding graphic, not a byte
            // of a control or an unfinished character. Preserve, never expand.
            (Chart::Ir134, 0x12) if pending == Pending::NONE
                && previous.is_graphic() => match rest {
                    [0x40..=0x7f, tail @ ..] => Ok(tail),
                    _ => Err(RegisteredError::UnsupportedRepertoire),
                },
            // T.101 I: APS and NSR use columns 4–7. T.101 III: APS uses
            // columns 2–7 or 10–15. Never perform terminal recovery.
            (Chart::Ir132, 0x1c | 0x1f) | (Chart::Ir135, 0x1c) if pending == Pending::NONE => {
                let [row, col, tail @ ..] = rest else {
                    return Err(RegisteredError::UnsupportedRepertoire);
                };
                let valid = |b| match self.chart {
                    Chart::Ir132 => matches!(b, 0x40..=0x7f),
                    _ => matches!(b, 0x20..=0x7f | 0xa0..=0xff),
                };
                if valid(*row) && valid(*col) {
                    Ok(tail)
                } else {
                    Err(RegisteredError::UnsupportedRepertoire)
                }
            }
            (Chart::Ir1, 0x08..=0x0d) | (Chart::Ir106, 0x08 | 0x0a | 0x0c | 0x0d | 0x1a) => {
                pending.control().map(|()| rest)
            }
            // X.680 Table 8; ECMA-35 §6.4.2. An assigned transmission or
            // device control is a character. There is no transport frame
            // inside a string value: DLE cannot quote ESC, CAN cannot erase a
            // prefix, NUL and EM cannot truncate it. IR 140 replaces EM by SS2.
            (Chart::Ir1 | Chart::Ir7 | Chart::Ir26 | Chart::Ir36 | Chart::Ir74 | Chart::Ir130 | Chart::Ir140,
                0..=6 | 16..=24 | 26)
            | (Chart::Ir1 | Chart::Ir7 | Chart::Ir26 | Chart::Ir36 | Chart::Ir74 | Chart::Ir130, 25)
            | (Chart::Ir1, 0x07 | 0x1c..=0x1f) if pending == Pending::NONE => Ok(rest),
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
                if pending == Pending::NONE =>
            {
                Ok(rest)
            }
            _ => Err(RegisteredError::UnsupportedRepertoire),
        }
    }

    fn designation(self, bytes: &[u8], immediate: bool) -> Result<(Self, &[u8]), RegisteredError> {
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
            _ => return Err(RegisteredError::UnsupportedRepertoire),
        };
        if immediate && self.chart == next {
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

    pub(super) fn select(
        self,
        bytes: &[u8],
        kind: RegisteredKind,
    ) -> Result<(Self, &[u8]), RegisteredError> {
        let (next, rest) = self.designation(bytes, false)?;
        match (kind, next.chart) {
            (RegisteredKind::GeneralString, _)
            | (RegisteredKind::TeletexString, Chart::Ir106)
            | (RegisteredKind::VideotexString, Chart::Ir1) => Ok((next, rest)),
            _ => Err(RegisteredError::UnsupportedRepertoire),
        }
    }

    pub(super) fn replace_for_replay(self, bytes: &[u8]) -> Result<(Self, &[u8]), RegisteredError> {
        let (next, rest) = self.designation(bytes, true)?;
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
    ) -> Result<(Self, &[u8]), RegisteredError> {
        let (next, rest) = self.designation(bytes, true)?;
        // ECMA-35 §8.5.1: designation also invokes C0. X.690 §11.4:
        // require immediate use before accepting the change.
        let (&first, tail) = rest.split_first().ok_or(INVALID)?;
        // ECMA-35 §6.4.2 assigns ESC to every primary set, not just IR 104.
        // Replay the complete graphic/C1 designation (including revision
        // prefixes) with the live registers. Do not admit unused C0 chains.
        if (next.is_ir135() && first == 0x1f) // replay once, including the reset suffix
            || (next.chart == Chart::Ir74 && first == 0x1c) // consume once with live modes
            || next.starts_instruction(first)
            || next.super_shift(first)
            || (next.locking_shifts() && matches!(first, 0x0e | 0x0f))
            || matches!(rest, [0x1b, b'(' | b'-' | b'$' | b'"' | b'&' | b'~', ..])
        {
            return Ok((next, rest));
        }
        next.simple(first, tail, Pending::NONE, previous)?;
        // The admitted first control still has to take effect. In particular,
        // BACKSPACE can change the meaning of an adjacent national graphic.
        Ok((next, rest))
    }
}

pub(super) fn backspace(
    previous: Adjacent,
    primary: Set,
    rest: &[u8],
) -> Result<Adjacent, RegisteredError> {
    if previous.needs_base() {
        let (primary, input) = match rest {
            [0x1b, b'!', tail @ ..] => primary.replace_for_replay(tail)?,
            _ => (primary, rest),
        };
        let Some(&next) = input.first() else {
            return Err(RegisteredError::UnsupportedRepertoire);
        };
        if !(matches!(next, 0x20..=0x7e | 0xa0..=0xff)
            || matches!(
                input,
                [
                    0x1b,
                    b'(' | b'-' | b'$' | b'&' | b'n' | b'o' | b'|'..=b'~',
                    ..
                ]
            )
            || (primary.locking_shifts() && matches!(next, 0x0e | 0x0f))
            || primary.single_shift(next).is_some())
        {
            return Err(RegisteredError::UnsupportedRepertoire);
        }
    }

    Ok(previous.backspace())
}
