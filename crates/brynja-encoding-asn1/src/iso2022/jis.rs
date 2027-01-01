//! IR 74, JIS C 6225:1979 (X 0207), §§4–5 and Annexes 1–2.
//! An identifier and its decimal operands are never graphic characters.
use super::RegisteredError::{self, UnsupportedRepertoire as Invalid};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Agreement {
    None,
    JapanMarc,
    Jis(Option<(u16, u16)>),
}

// Keep only settings or actions needed to find the next character boundary.
// In particular, never allocate for a tab list or iterate a repetition count.
pub(super) enum Operation {
    Ordinary,
    Code { representation: u8, bytes: usize },
    Pattern(usize),
    Transfer { external: bool },
    Repeat(usize),
    Command,
    EndCommand,
    External,
    Reset,
    Half,
    Compound,
}

// §5.4(2): each byte carries a digit. The column of its *last* digit
// separates operands or ends the list. A separator promises another digit.
struct Parameters<'a> {
    rest: &'a [u8],
    more: bool,
}

impl Parameters<'_> {
    fn next(&mut self) -> Result<u128, RegisteredError> {
        if !self.more {
            return Err(Invalid);
        }
        let mut value = 0u128;
        loop {
            let (&b, tail) = self.rest.split_first().ok_or(Invalid)?;
            self.rest = tail;
            // Presentation quantities have no machine-width limit. Saturation
            // preserves every range comparison; an oversized byte span cannot
            // fit the input. Leading zeroes have no effect.
            value = value.saturating_mul(10).saturating_add(u128::from(b & 15));
            match b {
                0x20..=0x29 => continue,
                0x60..=0x69 => {}
                0x70..=0x79 => self.more = false,
                _ => return Err(Invalid),
            }
            return Ok(value);
        }
    }

    fn optional(&mut self, default: u128) -> Result<u128, RegisteredError> {
        if self.more { self.next() } else { Ok(default) }
    }

    fn list(&mut self, valid: impl Fn(u128) -> bool) -> Result<(), RegisteredError> {
        while self.more {
            if !valid(self.next()?) {
                return Err(Invalid);
            }
        }
        Ok(())
    }
}

impl Agreement {
    pub(super) fn parse(
        self,
        ir168_in_gl: bool,
        bytes: &[u8],
    ) -> Result<(Operation, &[u8]), RegisteredError> {
        let (&id, rest) = bytes.split_first().ok_or(Invalid)?;
        match self {
            Self::JapanMarc if ir168_in_gl && matches!(id, 0x4e..=0x53) => {
                return Ok((Operation::Ordinary, rest));
            }
            Self::Jis(_) => {}
            _ => return Err(Invalid),
        }

        // Table 4: unassigned positions and private column 7 are not commands.
        // Entries in columns 4–5 have no decimal parameters.
        let mut p = Parameters {
            rest,
            more: id < 0x40,
        };
        let op = match id {
            0x21 | 0x24 | 0x25 => {
                // PS, CP, LP
                p.next()?;
                Operation::Ordinary
            }
            0x22 | 0x26 | 0x27 => {
                // SAP, KGS, KGM
                p.next()?;
                p.optional(0)?;
                Operation::Ordinary
            }
            0x23 => {
                // STF: one or more positions
                p.list(|_| true)?;
                Operation::Ordinary
            }
            0x28 if p.next()? <= 3 => {
                // TF: second font index is device-defined
                p.optional(0)?;
                Operation::Ordinary
            }
            0x29 => {
                // LC: Annex 2 (46) requires the first two
                p.next()?;
                p.next()?;
                p.optional(0)?;
                p.optional(0)?;
                Operation::Ordinary
            }
            0x2a => {
                // HL
                p.list(|n| matches!(n, 0..=7 | 11..=17))?;
                Operation::Ordinary
            }
            0x2b if p.next()? <= 6 => Operation::Ordinary, // JF
            0x2c if p.next()? <= 8 && p.optional(0)? <= 8 => Operation::Ordinary, // SCU
            0x2d | 0x2e => {
                // KSM, KRM
                p.list(|n| matches!(n, 1..=4))?;
                Operation::Ordinary
            }
            0x2f => {
                // SCCC
                let representation = u8::try_from(p.next()?).map_err(|_| Invalid)?;
                let width = p.optional(2)?;
                if representation > 2 || width == 0 {
                    return Err(Invalid);
                }
                Operation::Code {
                    representation,
                    bytes: span(width),
                }
            }
            0x30 => {
                // SCP
                let width = p.next()?;
                let height = p.optional(width)?;
                let direction = p.optional(0)?;
                let packing = p.optional(0)?;
                if width == 0 || height == 0 || direction > 1 || packing > 1 {
                    return Err(Invalid);
                }
                let (across, lines) = if direction == 0 {
                    (width, height)
                } else {
                    (height, width)
                };
                Operation::Pattern(pattern_bytes(across, lines, packing == 1))
            }
            0x31 => {
                // AS
                p.list(|n| n <= 11)?;
                Operation::Ordinary
            }
            0x32 => match p.next()? {
                // CPT
                0 => Operation::Transfer { external: false },
                1 => Operation::Transfer { external: true },
                _ => return Err(Invalid),
            },
            0x33 => {
                // RCH: validate the byte span, never perform the repeat
                p.next()?;
                let bytes = p.optional(2)?;
                if bytes == 0 {
                    return Err(Invalid);
                }
                Operation::Repeat(span(bytes))
            }
            0x34 if p.next()? <= 2 => Operation::Ordinary, // KED
            0x40..=0x59 => Operation::Ordinary,
            0x5a => Operation::Command,
            0x5b => Operation::EndCommand,
            0x5c => Operation::External,
            0x5d => Operation::Reset,
            0x5e => Operation::Half,
            0x5f => Operation::Compound,
            _ => return Err(Invalid),
        };
        if p.more {
            return Err(Invalid);
        }
        Ok((op, p.rest))
    }
}

fn span(n: u128) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

// Annex 1 (7): one nibble per byte. Round once per scan line for
// unpacked patterns, once per entire bitmap for packed patterns.
pub(super) fn pattern_bytes(across: u128, lines: u128, packed: bool) -> usize {
    let bytes = if packed {
        across.saturating_mul(lines).div_ceil(4)
    } else {
        across.div_ceil(4).saturating_mul(lines)
    };
    span(bytes)
}
