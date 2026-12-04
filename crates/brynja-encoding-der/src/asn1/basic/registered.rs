//! Reviewed ISO 2022 graphics and initial controls, X.680 Table 8 / §48 and X.690 Table 3 / §11.4.

use super::{Asn1Error, BasicError, BasicType};
mod g1;
mod japanese;

#[cfg(test)]
mod marks_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod videotex_tests;

const INVALID: BasicError = BasicError::Value(Asn1Error::InvalidCharacterString);

#[derive(Clone, Copy, Eq, PartialEq)]
enum G0 {
    Japanese(japanese::Edition),
    Ir6,
    Ir13,
    Ir72,
    Ir89,
    Ir102,
    Ir103,
    Ir128,
    Ir150,
}

fn graphic(set: G0, octet: u8) -> Result<(), BasicError> {
    match (set, octet) {
        // JIS C 6220 Katakana, ISO-IR 13 sheets 3.57–60.
        (G0::Ir13, 0x21..=0x5f) => Ok(()),
        // IR 72 sheets 3.245–247 (mosaics); IR 89 sheets 3.284–286 (Arabic).
        (G0::Ir72, 0x40..=0x5e | 0x60..=0x6d | 0x70..=0x7d) => Ok(()),
        (G0::Ir89, 0x21..=0x72 | 0x7b..=0x7e) => Ok(()),
        // IR 128 sheets 3.407–410. Column 4 needs separate composition rules.
        (G0::Ir128, 0x21..=0x3f | 0x50..=0x7e) => Ok(()),
        (G0::Ir128, 0x40..=0x4f) => Err(BasicError::UnsupportedRepertoire),
        // IR 150 sheet 3.489 note 2: 5/2 is receive-only sigma; send 5/3.
        (G0::Ir150, 0x52) => Err(BasicError::UnsupportedRepertoire),
        (G0::Ir150, 0x5a | 0x60 | 0x7a) => Err(INVALID),
        // T.61 Fig. 2 note 4 gives receive aliases; this symmetric profile
        // accepts the supplementary sending forms, not the primary aliases.
        (G0::Ir102, 0x23 | 0x24) => Err(BasicError::UnsupportedRepertoire),
        (G0::Ir102, 0x5c | 0x5e | 0x60 | 0x7b | 0x7d | 0x7e) => Err(INVALID),
        // IR 103 spacing graphics, sheets 3.342–345.
        (G0::Ir103, 0x21..=0x28 | 0x2b | 0x30..=0x38 | 0x3b..=0x3f | 0x60..=0x64 | 0x66..=0x7e) => {
            Ok(())
        }
        (G0::Ir6 | G0::Ir102 | G0::Ir150, 0x21..=0x7e) => Ok(()),
        _ => Err(INVALID),
    }
}

// Latin pairs from T.61 Figure B-1 and ISO/IEC 6937:1994 Table 4.
// Both use the acute position with lowercase g, regardless of its name.
fn accented(mark: u8, letter: u8) -> bool {
    let letters: &[u8] = match mark {
        0x41 | 0x45 => b"AEIOU",
        0x42 => return letter == b'g' || b"ACEILNORSUYZ".contains(&letter.to_ascii_uppercase()),
        0x43 => b"ACEGHIJOSUWY",
        0x44 => b"AINOU",
        0x46 => b"AGU",
        0x47 => return letter == b'I' || b"CEGZ".contains(&letter.to_ascii_uppercase()),
        0x48 => b"AEIOUY",
        0x4a => b"AU",
        0x4b => return letter == b'G' || b"CKLNRST".contains(&letter.to_ascii_uppercase()),
        0x4d => b"OU",
        0x4e => b"AEIU",
        0x4f => b"CDELNRSTZ",
        _ => return false,
    };
    letters.contains(&letter.to_ascii_uppercase())
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Pending {
    None,
    Underline,
    Accent(u8),
    Ir156Accent(u8),
}

impl Pending {
    fn graphic(self, set: G0, octet: u8) -> Result<Self, BasicError> {
        if let Self::Ir156Accent(mark) = self {
            return if set == G0::Ir6 && accented(mark, octet) {
                Ok(Self::None)
            } else {
                Err(INVALID)
            };
        }
        if let Self::Accent(mark) = self {
            let allowed = match set {
                G0::Ir6 | G0::Ir102 => accented(mark, octet),
                // T.61 fig. E-2. The octets are IR 150 letters, not ASCII.
                G0::Ir150 => match mark {
                    0x42 => b"AEGIOUY".contains(&octet.to_ascii_uppercase()),
                    0x48 => b"IU".contains(&octet.to_ascii_uppercase()),
                    _ => false,
                },
                _ => false,
            };
            return if allowed {
                Ok(Self::None)
            } else {
                Err(INVALID)
            };
        }
        match (set, octet) {
            // T.61 defines underline only over its own reviewed repertoire.
            (G0::Ir13 | G0::Ir72 | G0::Ir89 | G0::Ir128, _) if self == Self::Underline => {
                Err(BasicError::UnsupportedRepertoire)
            }
            (G0::Ir103, 0x4c) if self == Self::None => Ok(Self::Underline),
            // An accent can itself be underlined. Its base completes both.
            (G0::Ir103, 0x41..=0x48 | 0x4a..=0x4b | 0x4d..=0x4f) => Ok(Self::Accent(octet)),
            _ => graphic(set, octet).map(|()| Self::None),
        }
    }

    fn consume(self, set: G0, first: u8, rest: &[u8]) -> Result<(Self, &[u8]), BasicError> {
        if let G0::Japanese(edition) = set {
            let (&second, remaining) = rest.split_first().ok_or(INVALID)?;
            if !edition.assigned(first, second) {
                return Err(INVALID);
            }
            if self != Self::None {
                return Err(BasicError::UnsupportedRepertoire);
            }
            Ok((Self::None, remaining))
        } else {
            Ok((self.graphic(set, first)?, rest))
        }
    }

    fn control(self) -> Result<(), BasicError> {
        match self {
            Self::Accent(_) | Self::Ir156Accent(_) => Err(INVALID),
            Self::None | Self::Underline => Ok(()),
        }
    }
}

pub(super) fn validate(kind: BasicType, mut bytes: &[u8]) -> Result<(), BasicError> {
    use BasicType::{
        GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString,
    };
    let (mut current, has_delete, admits_ir6) = match kind {
        GraphicString | ObjectDescriptor => (G0::Ir6, false, true),
        GeneralString => (G0::Ir6, true, true),
        TeletexString => (G0::Ir102, true, true),
        VideotexString => (G0::Ir102, true, false),
        _ => return Err(INVALID),
    };
    let mut pending = Pending::None;
    let mut right = None;
    while let Some((&octet, rest)) = bytes.split_first() {
        bytes = rest;
        match octet {
            // SPACE is independent of G0: it can be underlined or turn a
            // pending diacritic into its separate graphic (T.61 §4.1.3.1).
            0x20 => {
                // ISO 6937 §8.3(b): these three spacing accents already
                // have single-byte IR 6 forms, unlike in T.61.
                if matches!(pending, Pending::Ir156Accent(0x41 | 0x43 | 0x44)) {
                    return Err(INVALID);
                }
                pending = Pending::None;
            }
            // These controls do not change ISO 2022 designation or invocation.
            0x08..=0x0d if matches!(kind, GeneralString | VideotexString) => pending.control()?,
            // IR 73 is already invoked for Videotex. 9B is CSI, not a
            // complete attribute; do not admit it without a sequence parser.
            0x80..=0x9a | 0x9c..=0x9f if kind == VideotexString => (),
            0x08 | 0x0a | 0x0c | 0x0d | 0x1a | 0x8b | 0x8c if kind == TeletexString => {
                pending.control()?
            }
            0x7f if has_delete && pending == Pending::None => (),
            0x1b => {
                let (&intermediate, rest) = rest.split_first().ok_or(INVALID)?;
                if intermediate == b'-' {
                    if pending != Pending::None {
                        return Err(BasicError::UnsupportedRepertoire);
                    }
                    let (set, first, remaining) = g1::designate(kind, right, rest)?;
                    right = Some(set);
                    pending = first;
                    bytes = remaining;
                    continue;
                }
                let (next, rest) = if intermediate == b'(' {
                    let (&selector, rest) = rest.split_first().ok_or(INVALID)?;
                    match selector {
                        b'!' => {
                            let (&final_byte, rest) = rest.split_first().ok_or(INVALID)?;
                            if final_byte != b'@' {
                                return Err(BasicError::UnsupportedRepertoire);
                            }
                            (G0::Ir150, rest)
                        }
                        b'B' if admits_ir6 => (G0::Ir6, rest),
                        b'B' => return Err(INVALID),
                        b'I' if kind != TeletexString => (G0::Ir13, rest),
                        b'd' if kind != TeletexString => (G0::Ir72, rest),
                        b'k' if kind != TeletexString => (G0::Ir89, rest),
                        b'|' if kind != TeletexString => (G0::Ir128, rest),
                        b'I' | b'd' | b'k' | b'|' => return Err(INVALID),
                        b'u' => (G0::Ir102, rest),
                        b'v' if kind != VideotexString => (G0::Ir103, rest),
                        b'v' => return Err(INVALID),
                        _ => return Err(BasicError::UnsupportedRepertoire),
                    }
                } else {
                    let (edition, rest) = japanese::designation(intermediate, rest)?;
                    (G0::Japanese(edition), rest)
                };
                // G0 is already invoked in GL. Designate only for an actual
                // graphic in the new set. SPACE and DELETE need no designation.
                if current == next {
                    return Err(INVALID);
                }
                let (&first, remaining) = rest.split_first().ok_or(INVALID)?;
                (pending, bytes) = pending.consume(next, first, remaining)?;
                current = next;
            }
            0x21..=0x7e => (pending, bytes) = pending.consume(current, octet, rest)?,
            0x7f => return Err(INVALID),
            0xa0..=0xff => {
                let set = right.ok_or(BasicError::UnsupportedRepertoire)?;
                if pending != Pending::None {
                    return Err(BasicError::UnsupportedRepertoire);
                }
                pending = set.graphic(octet)?;
            }
            // Unreviewed controls and invocation mechanisms.
            _ => return Err(BasicError::UnsupportedRepertoire),
        }
    }
    if pending == Pending::None {
        Ok(())
    } else {
        Err(INVALID)
    }
}
