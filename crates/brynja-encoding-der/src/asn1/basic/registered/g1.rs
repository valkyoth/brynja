//! Reviewed 96-position G1 sets; at most one active G1 invocation area at a time.

use super::{BasicError, BasicType, INVALID, Pending};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum G1 {
    // Keep distinct registrations distinct even where their occupied cells coincide.
    Latin(u8),
    Ir126,
    Ir127,
    Ir129,
    Ir138,
    Ir144,
    Ir153,
    Ir156,
    Ir164,
    Ir166,
    Ir198,
    Ir227,
}

impl G1 {
    pub(super) fn left_graphic(self, octet: u8) -> Result<Pending, BasicError> {
        // ECMA-35 §8.3.1: both edge cells belong to a 96-position set.
        if !(0x20..=0x7f).contains(&octet) {
            return Err(INVALID);
        }
        self.graphic(octet | 0x80)
    }

    pub(super) fn graphic(self, octet: u8) -> Result<Pending, BasicError> {
        let assigned = match self {
            // IR 109 (Latin-3) leaves seven cells empty. The other admitted
            // Latin charts have 96 assigned spacing characters.
            Self::Latin(b'C') => {
                octet >= 0xa0 && !matches!(octet, 0xa5 | 0xae | 0xbe | 0xc3 | 0xd0 | 0xe3 | 0xf0)
            }
            Self::Latin(_) => octet >= 0xa0,
            // IR 126 is the 1986 registration, not the later IR 227 superset.
            Self::Ir126 => {
                octet >= 0xa0 && !matches!(octet, 0xa4 | 0xa5 | 0xaa | 0xae | 0xd2 | 0xff)
            }
            Self::Ir129 => matches!(octet, 0xa0..=0xbf | 0xdf..=0xff),
            Self::Ir127 => {
                matches!(octet, 0xa0 | 0xa4 | 0xac..=0xad | 0xbb | 0xbf | 0xc1..=0xda | 0xe0..=0xf2)
            }
            // IR 198 extends the Hebrew chart with two directionality marks.
            Self::Ir138 | Self::Ir198 => {
                matches!(octet, 0xa0 | 0xa2..=0xbe | 0xdf..=0xfa)
                    || (self == Self::Ir198 && matches!(octet, 0xfd | 0xfe))
            }
            Self::Ir144 => octet >= 0xa0,
            Self::Ir153 => matches!(octet, 0xa0 | 0xa1 | 0xad | 0xb0..=0xef | 0xf1),
            Self::Ir156 => match octet {
                0xc1..=0xc8 | 0xca | 0xcb | 0xcd..=0xcf => {
                    return Ok(Pending::Ir156Accent(octet & 0x7f));
                }
                0xa0..=0xa3 | 0xa5 | 0xa7..=0xbf | 0xd0..=0xd7 | 0xdc..=0xe4 | 0xe6..=0xff => true,
                _ => false,
            },
            Self::Ir164 => matches!(octet, 0xe0..=0xfa),
            Self::Ir166 => matches!(octet, 0xa0..=0xda | 0xdf..=0xfb),
            Self::Ir227 => octet >= 0xa0 && !matches!(octet, 0xae | 0xd2 | 0xff),
        };
        if assigned {
            Ok(Pending::None)
        } else {
            Err(INVALID)
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum State {
    Empty,
    Right(G1),
    Left(G1),
    Saved(G1), // Still designated, but LS0 restored G0 to GL.
}

pub(super) fn designate(
    kind: BasicType,
    active: State,
    has_shifts: bool,
    bytes: &[u8],
) -> Result<(State, Pending, &[u8]), BasicError> {
    let (&final_byte, rest) = bytes.split_first().ok_or(INVALID)?;
    let broad = matches!(
        kind,
        BasicType::GraphicString | BasicType::GeneralString | BasicType::ObjectDescriptor
    );
    let set = match final_byte {
        id @ (b'A'..=b'D' | b'M' | b'V' | b'Y' | b'_' | b'b' | b'f') => {
            if !broad {
                return Err(INVALID);
            }
            G1::Latin(id)
        }
        b'F' => G1::Ir126,
        b'G' if broad => G1::Ir127,
        b'H' if broad => G1::Ir138,
        b'T' if broad => G1::Ir166,
        b'^' if broad => G1::Ir198,
        b'i' if broad => G1::Ir227,
        b'G' | b'H' | b'T' | b'^' | b'i' => return Err(INVALID),
        b'}' if kind != BasicType::TeletexString => G1::Ir129,
        b'}' => return Err(INVALID),
        b'L' => G1::Ir144,
        b'O' => G1::Ir153,
        b'R' if kind != BasicType::VideotexString => G1::Ir156,
        b'R' => return Err(INVALID),
        b'S' => G1::Ir164,
        _ => return Err(BasicError::UnsupportedRepertoire),
    };
    if matches!(active, State::Right(old) | State::Left(old) | State::Saved(old) if old == set) {
        return Err(INVALID);
    }
    // X.690 Table 3 initializes GL, not GR. ECMA-35 §7.3: once G1
    // has shift status, designating a replacement invokes it immediately.
    let (left, rest) = match (active, rest) {
        (State::Empty | State::Saved(_), [0x1b, b'~', tail @ ..]) => (false, tail),
        (State::Empty | State::Saved(_), [0x0e, tail @ ..]) if has_shifts => (true, tail),
        (State::Right(_), _) => (false, rest),
        (State::Left(_), _) => (true, rest),
        _ => return Err(INVALID),
    };
    let (&first, remaining) = rest.split_first().ok_or(INVALID)?;
    if left {
        Ok((State::Left(set), set.left_graphic(first)?, remaining))
    } else {
        Ok((State::Right(set), set.graphic(first)?, remaining))
    }
}
