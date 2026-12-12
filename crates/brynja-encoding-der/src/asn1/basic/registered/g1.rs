//! Reviewed 96-position G1 sets; at most one active G1 invocation area at a time.

use super::{Adjacent, BasicError, BasicType, INVALID, Pending};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum G1 {
    // Keep distinct registrations distinct even where their occupied cells coincide.
    Full(u8),
    Ir109,
    Ir126,
    Ir127,
    Ir129,
    Ir138,
    Ir142,
    Ir144,
    Ir152,
    Ir153,
    Ir154,
    Ir155,
    Ir156,
    Ir158,
    Ir164,
    Ir166,
    Ir167,
    Ir180,
    Ir181,
    Ir198,
    Ir208,
    Ir227,
    Ir234,
}

impl G1 {
    // Underline may prefix an IR 142 spacing graphic or accent. In the
    // latter case graphic() still returns a pending accent requiring its base.
    pub(super) fn accepts_prefix(self, prefix: Pending, gr: u8) -> bool {
        prefix == Pending::None
            || (self == Self::Ir142 && prefix == Pending::Ir142Underline && gr != 0xcc)
    }

    pub(super) fn graphic(self, octet: u8) -> Result<Pending, BasicError> {
        self.following(octet, Adjacent::Other)
    }

    // IR 180 assigns B0–B4 to combining tones. TCVN 5712:1993 §§4.4,
    // 4.7 and 5.2 put them AFTER the vowel, only if no direct VN2 cell
    // exists. The caller has already designated and invoked the G1 set.
    pub(super) fn following(self, octet: u8, previous: Adjacent) -> Result<Pending, BasicError> {
        let assigned = match self {
            Self::Ir109 => {
                octet >= 0xa0 && !matches!(octet, 0xa5 | 0xae | 0xbe | 0xc3 | 0xd0 | 0xe3 | 0xf0)
            }
            Self::Full(_) => octet >= 0xa0,
            // IR 126 is the 1986 registration, not the later IR 227 superset.
            Self::Ir126 => {
                octet >= 0xa0 && !matches!(octet, 0xa4 | 0xa5 | 0xaa | 0xae | 0xd2 | 0xff)
            }
            Self::Ir129 => matches!(octet, 0xa0..=0xbf | 0xdf..=0xff),
            Self::Ir127 => {
                matches!(octet, 0xa0 | 0xa4 | 0xac..=0xad | 0xbb | 0xbf | 0xc1..=0xda | 0xe0..=0xf2)
            }
            // These are G1 characters, not a C1 instruction or an ISO 2022
            // register change. Bidi layout (including unmatched PDF) is not
            // part of read/write validation. DE remains a hole in all three.
            Self::Ir138 | Self::Ir198 | Self::Ir234 => {
                matches!(octet, 0xa0 | 0xa2..=0xbe | 0xdf..=0xfa)
                    || (self != Self::Ir138 && matches!(octet, 0xfd | 0xfe))
                    || (self == Self::Ir234 && matches!(octet, 0xd9..=0xdd | 0xfb..=0xfc))
            }
            Self::Ir142 => match octet {
                // Sheet 3.443, notes 3–4: underline is not a letter accent.
                0xc1..=0xc8 | 0xca | 0xcb | 0xcd..=0xcf => {
                    return Ok(Pending::Iso6937Part2Accent(octet & 0x7f));
                }
                0xcc => return Ok(Pending::Ir142Underline),
                _ => {
                    matches!(octet, 0xa0..=0xa5 | 0xa7 | 0xa9..=0xbf | 0xd0..=0xd7 | 0xdc..=0xe4 | 0xe6..=0xff)
                }
            },
            Self::Ir144 => octet >= 0xa0,
            Self::Ir152 => {
                matches!(octet, 0xaa | 0xac..=0xaf | 0xba | 0xd4..=0xd5 | 0xdc..=0xe0 | 0xe6..=0xe7 | 0xea | 0xec..=0xef | 0xf6..=0xf7 | 0xfa | 0xfc..=0xfd)
            }
            Self::Ir153 => matches!(octet, 0xa0 | 0xa1 | 0xad | 0xb0..=0xef | 0xf1),
            Self::Ir154 => {
                octet >= 0xa0 && !matches!(octet, 0xa0..=0xa1 | 0xa5 | 0xb0..=0xb1 | 0xc0)
            }
            Self::Ir155 => matches!(octet, 0xc0..=0xce | 0xd0..=0xdd),
            Self::Ir156 => match octet {
                0xc1..=0xc8 | 0xca | 0xcb | 0xcd..=0xcf => {
                    return Ok(Pending::Ir156Accent(octet & 0x7f));
                }
                0xa0..=0xa3 | 0xa5 | 0xa7..=0xbf | 0xd0..=0xd7 | 0xdc..=0xe4 | 0xe6..=0xff => true,
                _ => false,
            },
            Self::Ir158 => matches!(octet, 0xa0 | 0xb0 | 0xc0..=0xcf | 0xe0..=0xef),
            Self::Ir164 => matches!(octet, 0xe0..=0xfa),
            Self::Ir166 => matches!(octet, 0xa0..=0xda | 0xdf..=0xfb),
            // IR 167 sheet 3.548 assigns vocalization marks to individual cells.
            Self::Ir167 => matches!(octet, 0xa0 | 0xa4 | 0xa8..=0xf2 | 0xfb..=0xff),
            Self::Ir180 => match octet {
                0xb0..=0xb4 => match previous {
                    Adjacent::Ir6Vowel | Adjacent::Ir180Vowel { dot_only: false } => true,
                    Adjacent::Ir180Vowel { dot_only: true } if octet == 0xb4 => true,
                    _ => return Err(BasicError::UnsupportedRepertoire),
                },
                _ => octet >= 0xa0,
            },
            Self::Ir181 => {
                octet >= 0xa0
                    && !matches!(octet, 0xaf | 0xc2 | 0xcc..=0xcd | 0xcf | 0xd2 | 0xd4 | 0xe0 | 0xef | 0xf2 | 0xfd..=0xff)
            }
            Self::Ir208 => matches!(octet, 0xe0..=0xfc),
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
    Both(G1),
    Saved(G1), // Still designated, but no longer invoked.
}

impl State {
    // ISO 2022 (ECMA-35 §8.3.3, note 25) allows one register to
    // be invoked in both halves. Designation changes that ONE chart.
    pub(super) fn left(self) -> Option<G1> {
        match self {
            Self::Left(set) | Self::Both(set) => Some(set),
            _ => None,
        }
    }

    pub(super) fn right(self) -> Option<G1> {
        match self {
            Self::Right(set) | Self::Both(set) => Some(set),
            _ => None,
        }
    }

    pub(super) fn at(self, octet: u8) -> Option<G1> {
        match octet {
            0x20..=0x7f => self.left(),
            0xa0..=0xff => self.right(),
            _ => None,
        }
    }

    pub(super) fn read(
        self,
        prefix: Pending,
        previous: Adjacent,
        bytes: &[u8],
    ) -> Result<(Pending, Adjacent, &[u8]), BasicError> {
        let (&first, tail) = bytes.split_first().ok_or(INVALID)?;
        let set = self.at(first).ok_or(INVALID)?;
        let cell = first | 0x80;
        if !set.accepts_prefix(prefix, cell) {
            return Err(INVALID);
        }
        Ok((set.following(cell, previous)?, set.adjacency(cell), tail))
    }

    pub(super) fn invoke(&mut self, left: bool, bytes: &[u8]) -> Result<(), BasicError> {
        if bytes.first().is_none_or(|b| (*b < 0x80) != left) {
            return Err(INVALID);
        }
        *self = self.invoked(left)?;
        Ok(())
    }

    fn invoked(self, left: bool) -> Result<Self, BasicError> {
        match (self, left) {
            (Self::Saved(set), true) => Ok(Self::Left(set)),
            (Self::Saved(set), false) => Ok(Self::Right(set)),
            (Self::Right(set), true) | (Self::Left(set), false) => Ok(Self::Both(set)),
            _ => Err(INVALID),
        }
    }

    // LS0 affects GL only; the right lock survives unchanged.
    pub(super) fn restore(self) -> Result<Self, BasicError> {
        match self {
            Self::Both(set) => Ok(Self::Right(set)),
            Self::Left(set) => Ok(Self::Saved(set)),
            _ => Err(INVALID),
        }
    }
}

impl G1 {
    // The logical chart position is independent of the invocation area.
    pub(super) fn adjacency(self, gr: u8) -> Adjacent {
        match (self, gr) {
            (Self::Ir129, _) => Adjacent::Ir136Spacing,
            (Self::Ir180, 0xa1..=0xa4) => Adjacent::Ir180Vowel { dot_only: true },
            (Self::Ir180, 0xa5..=0xa6) => Adjacent::Ir180Vowel { dot_only: false },
            _ => Adjacent::Graphic,
        }
    }
}

pub(super) fn chart(final_byte: u8) -> Result<G1, BasicError> {
    Ok(match final_byte {
        // All 96 cells assigned; identity is the final byte, not the shape.
        id @ (b'@'..=b'B'
        | b'D'..=b'E'
        | b'I'
        | b'K'
        | b'M'
        | b'V'
        | b'Y'
        | b'\\'
        | b']'
        | b'_'..=b'f'
        | b'h') => G1::Full(id),
        b'C' => G1::Ir109,
        b'J' => G1::Ir142,
        b'N' => G1::Ir152,
        b'P' => G1::Ir154,
        b'Q' => G1::Ir155,
        b'X' => G1::Ir158,
        b'U' => G1::Ir167,
        b'Z' => G1::Ir180,
        b'[' => G1::Ir181,
        b'g' => G1::Ir208,
        b'j' => G1::Ir234,
        b'F' => G1::Ir126,
        b'G' => G1::Ir127,
        b'H' => G1::Ir138,
        b'T' => G1::Ir166,
        b'^' => G1::Ir198,
        b'i' => G1::Ir227,
        b'}' => G1::Ir129,
        b'L' => G1::Ir144,
        b'O' => G1::Ir153,
        b'R' => G1::Ir156,
        b'S' => G1::Ir164,
        _ => return Err(BasicError::UnsupportedRepertoire),
    })
}

pub(super) fn designate(
    kind: BasicType,
    active: State,
    primary: super::c0::Set,
    previous: Adjacent,
    bytes: &[u8],
) -> Result<(State, Pending, Adjacent, &[u8]), BasicError> {
    let (&final_byte, rest) = bytes.split_first().ok_or(INVALID)?;
    let set = chart(final_byte)?;
    // Table 8 gives finite lists for the service string types. Only the
    // three broad types may select every known registration.
    let permitted = match kind {
        BasicType::TeletexString => matches!(
            set,
            G1::Ir126 | G1::Ir144 | G1::Ir153 | G1::Ir156 | G1::Ir164
        ),
        BasicType::VideotexString => matches!(
            set,
            G1::Ir126 | G1::Ir129 | G1::Ir144 | G1::Ir153 | G1::Ir164
        ),
        BasicType::GraphicString | BasicType::GeneralString | BasicType::ObjectDescriptor => true,
        _ => false,
    };
    if !permitted {
        return Err(INVALID);
    }
    if matches!(active, State::Right(old) | State::Left(old) | State::Both(old) | State::Saved(old) if old == set)
    {
        return Err(INVALID);
    }
    // X.690 Table 3 initializes GL, not GR. ECMA-35 §7.3: designation
    // replaces the chart everywhere that register already has shift status.
    let mut active = match active {
        State::Empty | State::Saved(_) => State::Saved(set),
        State::Left(_) => State::Left(set),
        State::Right(_) => State::Right(set),
        State::Both(_) => State::Both(set),
    };
    if let [ss, first @ 0x20..=0x7f, tail @ ..] = rest
        && primary.super_shift(*ss)
        && active.left().is_none()
    {
        let gr = *first | 0x80;
        return Ok((
            active,
            set.following(gr, previous)?,
            set.adjacency(gr),
            tail,
        ));
    }
    let rest = match rest {
        [0x1b, b'~', tail @ ..] => {
            active.invoke(false, tail)?;
            tail
        }
        [0x0e, tail @ ..] if primary.locking_shifts() => {
            active.invoke(true, tail)?;
            tail
        }
        _ => rest,
    };
    let (pending, adjacent, remaining) = active.read(Pending::None, previous, rest)?;
    Ok((active, pending, adjacent, remaining))
}
