//! Reviewed ISO 2022 graphics and initial controls, X.680 Table 8 / §48 and X.690 Table 3 / §11.4.

use super::{Asn1Error, BasicError, BasicType};
mod c0;
mod c1;
mod g1;
mod ir107;
mod ir108;
mod ir73;
mod multibyte;

#[cfg(test)]
mod marks_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod videotex_tests;

const INVALID: BasicError = BasicError::Value(Asn1Error::InvalidCharacterString);

#[derive(Clone, Copy, Eq, PartialEq)]
enum G0 {
    Multibyte(multibyte::Set),
    SpacingChart(u8), // Retain the G0 final even for identically occupied charts.
    // The reviewed national ISO 646 sets have the same occupied cells,
    // but different identities: switching between two of them is meaningful.
    National646(u8),
    Ir6,
    Ir13,
    Ir72,
    Ir89,
    Ir102,
    Ir103,
    Ir128,
    Ir150,
    Ir151,
    Ir170,
    Ir207,
    Ir230,
    Ir231,
    Ir232,
}

fn graphic(set: G0, octet: u8) -> Result<(), BasicError> {
    match (set, octet) {
        // UK teletext (47), CCITT mosaic (71), T.101 mosaic-1 (137)
        // and the enlarged chart sharing IR 72's designation (173).
        (G0::SpacingChart(b'V' | b'c'), 0x21..=0x7e)
        | (G0::SpacingChart(b'y'), 0x21..=0x3f | 0x60..=0x6d | 0x70..=0x7d)
        | (G0::SpacingChart(b'd'), 0x21..=0x2d | 0x2f..=0x7d) => Ok(()),
        // IR 70 (revised) and IR 99. Column 4 contains non-spacing
        // marks, except for the two unassigned positions in IR 70.
        (G0::SpacingChart(b'b'), 0x40..=0x48 | 0x4a..=0x4b | 0x4d..=0x4f)
        | (G0::SpacingChart(b't'), 0x40..=0x4f) => Err(BasicError::UnsupportedRepertoire),
        (G0::SpacingChart(b'b'), 0x21..=0x3f | 0x50..=0x55 | 0x5c..=0x64 | 0x66..=0x7e)
        | (G0::SpacingChart(b't'), 0x21..=0x3f | 0x50..=0x7e) => Ok(()),
        // IR 18 and 19 leave 7/1 empty. The withdrawn ELOT chart (IR 88)
        // has three different holes; its successor IR 126 is a different set.
        (G0::SpacingChart(b'[' | b'\\'), 0x21..=0x70 | 0x72..=0x7e)
        | (G0::SpacingChart(b'U'), 0x21..=0x7e)
        | (G0::SpacingChart(b'j'), 0x21..=0x49 | 0x4b..=0x56 | 0x58..=0x69 | 0x6b..=0x7e) => Ok(()),
        // Bibliographic Greek: the two editions put diacritics and numeric
        // primes at different positions. Do not treat them as standalone
        // graphics until their contextual forms are validated.
        (G0::SpacingChart(b'X'), 0x21..=0x2f | 0x35..=0x38 | 0x3b..=0x3e | 0x5e..=0x5f)
        | (G0::SpacingChart(b'S'), 0x21..=0x27 | 0x34..=0x35) => {
            Err(BasicError::UnsupportedRepertoire)
        }
        (G0::SpacingChart(b'X'), 0x41..=0x5d | 0x61..=0x7d)
        | (
            G0::SpacingChart(b'S'),
            0x30..=0x33 | 0x3b | 0x3f | 0x41..=0x42 | 0x44..=0x56 | 0x58..=0x5e | 0x61..=0x7e,
        ) => Ok(()),
        // NATS main sets fill all 94 cells, including the two fixed unit spaces.
        // Their additional sets share 14 positions, not all the same letters.
        (G0::SpacingChart(b'C' | b'E'), 0x21..=0x7e)
        | (
            G0::SpacingChart(b'D' | b'F'),
            0x41
            | 0x44..=0x45
            | 0x50
            | 0x55
            | 0x5b..=0x5c
            | 0x61
            | 0x64..=0x65
            | 0x70
            | 0x75
            | 0x7b..=0x7c,
        ) => Ok(()),
        // IR 37, 146 and 147 fill every graphic cell. IR 54 is sparse:
        // the corrected registration leaves 4/15 empty and assigns 5/15.
        (G0::SpacingChart(b'N' | b'{' | b'}'), 0x21..=0x7e)
        | (G0::SpacingChart(b'Q'), 0x40..=0x4e | 0x50..=0x53 | 0x5b | 0x5d | 0x5f..=0x73) => Ok(()),
        // INIS: the extensions register G0 as well as their historical G1 use.
        (
            G0::SpacingChart(b'W'),
            0x24..=0x25 | 0x27..=0x3e | 0x41..=0x5b | 0x5d | 0x61..=0x7a | 0x7c,
        )
        | (G0::SpacingChart(b']'), 0x3a..=0x3e | 0x5e..=0x7e)
        | (G0::SpacingChart(b'^'), 0x2c | 0x2e..=0x7e) => Ok(()),
        // JIS C 6229 OCR and ISO 2033 E13B. Printed shape variants have
        // no separate wire position. In IR 95 even a digit is unassigned.
        (G0::SpacingChart(b'm'), 0x22..=0x3f | 0x41..=0x5a | 0x5c..=0x5d | 0x7c)
        | (G0::SpacingChart(b'n'), 0x21..=0x5f | 0x61..=0x7d)
        | (G0::SpacingChart(b'o'), 0x23..=0x25 | 0x27)
        | (G0::SpacingChart(b'p'), 0x21..=0x5f | 0x7c)
        | (G0::SpacingChart(b'q'), 0x25)
        | (G0::SpacingChart(b'r'), 0x22..=0x23 | 0x26 | 0x30..=0x5f)
        | (G0::SpacingChart(b's'), 0x30..=0x3d) => Ok(()),
        // JIS C 6220 Katakana, ISO-IR 13 sheets 3.57–60.
        (G0::Ir13, 0x21..=0x5f) => Ok(()),
        // IR 72 sheets 3.245–247 (mosaics); IR 89 sheets 3.284–286 (Arabic).
        (G0::Ir72, 0x40..=0x5e | 0x60..=0x6d | 0x70..=0x7d) => Ok(()),
        (G0::Ir89, 0x21..=0x72 | 0x7b..=0x7e) => Ok(()),
        // IR 128 spacing graphics, sheets 3.407–410.
        (G0::Ir128, 0x21..=0x3f | 0x50..=0x7e) => Ok(()),
        // IR 150 sheet 3.489 note 2: 5/2 is receive-only sigma; send 5/3.
        (G0::Ir150, 0x52) => Err(BasicError::UnsupportedRepertoire),
        (G0::Ir150, 0x5a | 0x60 | 0x7a) => Err(INVALID),
        // ISO-IR 170 excludes the twelve national-variant positions.
        (G0::Ir170, 0x21..=0x22 | 0x25..=0x3f | 0x41..=0x5a | 0x5f | 0x61..=0x7a) => Ok(()),
        // ANSEL: these nonspacing positions are assigned, not malformed.
        // Do not admit them without checking the complete combining sequence.
        (G0::Ir231, 0x60..=0x7b | 0x7e) => Err(BasicError::UnsupportedRepertoire),
        (G0::Ir231, 0x21..=0x2e | 0x30..=0x3a | 0x3c..=0x3d | 0x40..=0x46) => Ok(()),
        (G0::Ir232, 0x31..=0x4e | 0x50..=0x6e) => Ok(()),
        (G0::Ir151 | G0::Ir207 | G0::Ir230, 0x21..=0x7e) => Ok(()),
        // T.61 Fig. 2 note 4 gives receive aliases; this symmetric profile
        // accepts the supplementary sending forms, not the primary aliases.
        (G0::Ir102, 0x23 | 0x24) => Err(BasicError::UnsupportedRepertoire),
        (G0::Ir102, 0x5c | 0x5e | 0x60 | 0x7b | 0x7d | 0x7e) => Err(INVALID),
        // IR 103 spacing graphics, sheets 3.342–345.
        (G0::Ir103, 0x21..=0x28 | 0x2b | 0x30..=0x38 | 0x3b..=0x3f | 0x60..=0x64 | 0x66..=0x7e) => {
            Ok(())
        }
        (G0::Ir6 | G0::National646(_) | G0::Ir102 | G0::Ir150, 0x21..=0x7e) => Ok(()),
        _ => Err(INVALID),
    }
}

// Latin pairs from T.61 Figure B-1, ISO/IEC 6937:1994 Table 4 and
// ANSI X3.110-1983 Table 18. All use the acute position with lowercase g.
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
    Ir128Mark(u8),
}

impl Pending {
    fn graphic(self, set: G0, octet: u8) -> Result<Self, BasicError> {
        if let Self::Ir128Mark(mark) = self {
            // Table 27 overlays on non-SPACE graphics are presentation
            // combinations, not additional Table 18 repertoire characters.
            if matches!(mark, 0x40 | 0x49 | 0x4c) || !matches!(set, G0::Ir6 | G0::Ir102) {
                return Err(BasicError::UnsupportedRepertoire);
            }
            return if accented(mark, octet) {
                Ok(Self::None)
            } else {
                Err(INVALID)
            };
        }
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
            (G0::Ir128, 0x40..=0x4f) if self == Self::None => Ok(Self::Ir128Mark(octet)),
            // T.61 defines underline only over its own reviewed repertoire.
            (_, _)
                if self == Self::Underline
                    && !matches!(set, G0::Ir6 | G0::Ir102 | G0::Ir103 | G0::Ir150) =>
            {
                Err(BasicError::UnsupportedRepertoire)
            }
            (G0::Ir103, 0x4c) if self == Self::None => Ok(Self::Underline),
            // An accent can itself be underlined. Its base completes both.
            (G0::Ir103, 0x41..=0x48 | 0x4a..=0x4b | 0x4d..=0x4f) => Ok(Self::Accent(octet)),
            _ => graphic(set, octet).map(|()| Self::None),
        }
    }

    fn consume(self, set: G0, first: u8, rest: &[u8]) -> Result<(Self, &[u8]), BasicError> {
        if let G0::Multibyte(set) = set {
            let (&second, remaining) = rest.split_first().ok_or(INVALID)?;
            set.check_pair(first, second)?;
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
            Self::Accent(_) | Self::Ir156Accent(_) | Self::Ir128Mark(_) => Err(INVALID),
            Self::None | Self::Underline => Ok(()),
        }
    }

    fn space(self) -> Result<Self, BasicError> {
        // ISO 6937 §8.3(b): these spacing accents have single-byte IR 6 forms.
        if matches!(self, Self::Ir156Accent(0x41 | 0x43 | 0x44)) {
            Err(INVALID)
        } else {
            Ok(Self::None)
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
    let mut primary = c0::Set::initial(kind);
    use g1::State;
    let mut g1 = State::Empty;
    let mut supplementary = c1::Set::initial(kind);
    let mut used_ir108 = false;
    while let Some((&octet, rest)) = bytes.split_first() {
        bytes = rest;
        if let (State::Left(set), 0x20..=0x7f) = (g1, octet) {
            if pending != Pending::None {
                return Err(INVALID);
            }
            pending = set.left_graphic(octet)?;
            continue;
        }
        let ir6_in_gl = current == G0::Ir6 && !matches!(g1, State::Left(_));
        match octet {
            // SPACE is independent of G0: it can be underlined or turn a
            // pending diacritic into its separate graphic (T.61 §4.1.3.1).
            0x20 => pending = pending.space()?,
            0x0e if primary.locking_shifts() => {
                let State::Saved(set) = g1 else {
                    return Err(BasicError::UnsupportedRepertoire);
                };
                if pending != Pending::None {
                    return Err(INVALID);
                }
                let (&first, remaining) = rest.split_first().ok_or(INVALID)?;
                pending = set.left_graphic(first)?;
                bytes = remaining;
                g1 = State::Left(set);
            }
            0x0f if primary.locking_shifts() => {
                let State::Left(set) = g1 else {
                    return Err(BasicError::UnsupportedRepertoire);
                };
                let (&first, remaining) = rest.split_first().ok_or(INVALID)?;
                (pending, bytes) = match first {
                    0x20 => (pending.space()?, remaining),
                    0x21..=0x7e => pending.consume(current, first, remaining)?,
                    0x7f if has_delete && pending == Pending::None => (Pending::None, remaining),
                    _ => return Err(INVALID),
                };
                g1 = State::Saved(set);
            }
            // ESC has its own parser below, even when no C0 set is designated.
            0x00..=0x1a | 0x1c..=0x1f => primary.consume(octet, pending)?,
            0x80..=0x9f => bytes = supplementary.consume(octet, rest, pending, ir6_in_gl)?,
            0x7f if has_delete && pending == Pending::None => (),
            0x1b => {
                let (&intermediate, rest) = rest.split_first().ok_or(INVALID)?;
                if intermediate == b'!' {
                    if kind != GeneralString || pending != Pending::None {
                        return Err(BasicError::UnsupportedRepertoire);
                    }
                    (primary, bytes) = primary.replace(rest)?;
                    continue;
                }
                if intermediate == b'%' {
                    if kind != VideotexString || pending != Pending::None || used_ir108 {
                        return Err(BasicError::UnsupportedRepertoire);
                    }
                    // This is a whole coding system, not a G0 replacement.
                    // On standard return the outer G0, G1 and C1 stay intact.
                    bytes = ir108::segment(rest)?;
                    used_ir108 = true;
                    continue;
                }
                if let Some((next, tail)) = c1::Set::designation(intermediate, rest)? {
                    (supplementary, bytes) =
                        supplementary.replace(next, tail, kind, pending, ir6_in_gl)?;
                    continue;
                }
                if intermediate == b'-' {
                    if pending != Pending::None {
                        return Err(BasicError::UnsupportedRepertoire);
                    }
                    (g1, pending, bytes) = g1::designate(kind, g1, primary.locking_shifts(), rest)?;
                    continue;
                }
                let (next, rest) = if intermediate == b'(' {
                    let (&selector, rest) = rest.split_first().ok_or(INVALID)?;
                    match selector {
                        b'!' => {
                            let (&final_byte, rest) = rest.split_first().ok_or(INVALID)?;
                            let next = match final_byte {
                                b'@' => G0::Ir150,
                                b'A'..=b'F'
                                    if !matches!(
                                        kind,
                                        GraphicString | ObjectDescriptor | GeneralString
                                    ) =>
                                {
                                    return Err(INVALID);
                                }
                                b'A' => G0::Ir151,
                                b'B' => G0::Ir170,
                                b'C' => G0::Ir207,
                                b'D' => G0::Ir230,
                                b'E' => G0::Ir231,
                                b'F' => G0::Ir232,
                                _ => return Err(BasicError::UnsupportedRepertoire),
                            };
                            (next, rest)
                        }
                        b'B' if admits_ir6 => (G0::Ir6, rest),
                        b'B' => return Err(INVALID),
                        id @ (b'C'..=b'F'
                        | b'N'
                        | b'Q'
                        | b'S'
                        | b'U'..=b'V'
                        | b'W'..=b'X'
                        | b'['..=b']'
                        | b'^'
                        | b'b'..=b'c'
                        | b'j'
                        | b'm'..=b't'
                        | b'y'
                        | b'{'
                        | b'}') => {
                            if !matches!(kind, GraphicString | ObjectDescriptor | GeneralString) {
                                return Err(INVALID);
                            }
                            (G0::SpacingChart(id), rest)
                        }
                        // Fully occupied ISO 646 variants. Retain the final
                        // byte: even two editions for the same language can
                        // assign different characters to the same position.
                        // Neither finite service-string list includes these.
                        id @ (b'A'
                        | b'G'..=b'H'
                        | b'J'..=b'L'
                        | b'T'
                        | b'Y'..=b'Z'
                        | b'`'..=b'a'
                        | b'f'..=b'i'
                        | b'z') => {
                            if !matches!(kind, GraphicString | ObjectDescriptor | GeneralString) {
                                return Err(INVALID);
                            }
                            (G0::National646(id), rest)
                        }
                        b'I' if kind != TeletexString => (G0::Ir13, rest),
                        b'd' if kind == VideotexString => (G0::Ir72, rest),
                        b'd' if kind != TeletexString => (G0::SpacingChart(b'd'), rest),
                        b'k' if kind != TeletexString => (G0::Ir89, rest),
                        b'|' if kind != TeletexString => (G0::Ir128, rest),
                        b'I' | b'd' | b'k' | b'|' => return Err(INVALID),
                        b'u' => (G0::Ir102, rest),
                        b'v' if kind != VideotexString => (G0::Ir103, rest),
                        b'v' => return Err(INVALID),
                        _ => return Err(BasicError::UnsupportedRepertoire),
                    }
                } else {
                    let (set, rest) = multibyte::designation(kind, intermediate, rest)?;
                    (G0::Multibyte(set), rest)
                };
                // Designate only for an actual graphic in the new set.
                // SPACE and DELETE do not need a different G0.
                if current == next {
                    return Err(INVALID);
                }
                // ECMA-35 §14.3: designation alone does not invoke an
                // inactive element. LS0 makes the new G0 available in GL;
                // the old G1 designation remains available to a later LS1.
                let rest = if let State::Left(set) = g1 {
                    if !primary.locking_shifts() {
                        return Err(BasicError::UnsupportedRepertoire);
                    }
                    g1 = State::Saved(set);
                    rest.strip_prefix(&[0x0f]).ok_or(INVALID)?
                } else {
                    rest
                };
                let (&first, remaining) = rest.split_first().ok_or(INVALID)?;
                (pending, bytes) = pending.consume(next, first, remaining)?;
                current = next;
            }
            0x21..=0x7e => (pending, bytes) = pending.consume(current, octet, rest)?,
            0x7f => return Err(INVALID),
            0xa0..=0xff => {
                let State::Right(set) = g1 else {
                    return Err(BasicError::UnsupportedRepertoire);
                };
                if pending != Pending::None {
                    return Err(BasicError::UnsupportedRepertoire);
                }
                pending = set.graphic(octet)?;
            }
        }
    }
    if pending == Pending::None {
        Ok(())
    } else {
        Err(INVALID)
    }
}
