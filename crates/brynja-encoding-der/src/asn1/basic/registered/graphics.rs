//! Single-byte G0 graphic cells. Stateful marks are handled by the caller.
use super::{BasicError, INVALID, multibyte};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum G0 {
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

// Latin pairs from T.61 Figure B-1, ISO/IEC 6937:1994 Table 4 and
// ANSI X3.110-1983 Table 18. All use the acute position with lowercase g.
pub(super) fn accented(mark: u8, letter: u8) -> bool {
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

pub(super) fn greek_accent(mark: u8, octet: u8) -> bool {
    match mark {
        0x42 => b"AEGIOUY".contains(&octet.to_ascii_uppercase()),
        0x48 => b"IU".contains(&octet.to_ascii_uppercase()),
        _ => false,
    }
}

// IR 38 sheet 3.120: note 5 (nonspacing) applies to these cells. Use only
// the listed marks; e.g. 49 and 57 are a middle bar and an oblique stroke.
pub(super) fn din31624_mark(mark: u8) -> bool {
    matches!(mark, 0x41..=0x48 | 0x4a | 0x4d..=0x50 | 0x53..=0x54 | 0x56 | 0x5b)
}

pub(super) fn din31624_letter(mark: u8, base: u8) -> bool {
    if mark == 0x48 {
        // IR 38 trema, excluding Ä/Ö/Ü (and lowercase) encoded in IR 21.
        return b"EHIWXY".contains(&base.to_ascii_uppercase()) || base == b't';
    }
    din31624_mark(mark) && iso5426_letter(mark, None, base)
}

// ISO 5426:1980 §§4.2, 5.1. Only the companion alphabet supplies these bases.
pub(super) fn iso5426_letter(mark: u8, second: Option<u8>, base: u8) -> bool {
    iso5426_bases(mark, second).contains(&base.to_ascii_uppercase())
        || (second.is_none()
            && matches!(
                (mark, base),
                (0x47, b'I') | (0x4a, b'w' | b'y') | (0x4f, b'j')
            ))
}

pub(super) fn iso5426_bases(mark: u8, second: Option<u8>) -> &'static [u8] {
    if let Some(second) = second {
        return match (mark, second) {
            (0x45, 0x53) => b"O",   // macron + ogonek
            (0x42, 0x50) => b"C",   // acute + cedilla
            (0x46, 0x50) => b"E",   // breve + cedilla
            (0x45, 0x56) => b"LR",  // macron + dot below
            (0x47, 0x56) => b"S",   // dot above + dot below
            (0x43, 0x56) => b"AEO", // circumflex + dot below
            (0x46, 0x56) => b"A",   // breve + dot below
            _ => super::stacks::above(mark, second),
        };
    }
    // Single marks: companion letters with witnesses in both cases (release
    // notes). Unicode does not distinguish the two filing forms at 48 and 49.
    match mark {
        0x40 => b"AEIOUY", // low rising tone
        0x41 => b"AEINOUWY",
        0x42 => b"ACEGIKLMNOPRSUWYZ",
        0x43 => b"ACEGHIJOSUWYZ",
        0x44 => b"AEINOUVY",
        0x45 => b"AEGIOUY",
        0x46 => b"AEGIOU",
        0x47 => b"ABCDEFGHMNOPRSTWXYZ",
        0x48 => b"EIU",              // diaeresis (not 4/9)
        0x49 => b"AOU",              // umlaut (not 4/8)
        0x4a => b"AU",               // ring above
        0x4d => b"OU",               // double acute
        0x4e => b"OU",               // horn
        0x4f => b"ACDEGHIKLNORSTUZ", // caron
        0x50 => b"CDEGHKLNRST",
        0x52 => b"ST", // comma below
        0x53 => b"AEIOU",
        0x54 => b"A", // ring below
        0x55 => b"H", // breve below
        0x56 => b"ABDEHIKLMNORSTUVWYZ",
        0x57 => b"U",      // diaeresis below
        0x5b => b"DELNTU", // circumflex below
        _ => b"",
    }
}

// Adjacency of decoded characters, not neighboring bytes: a designation
// or locking shift can intervene without contributing a character.
#[derive(Clone, Copy)]
pub(super) enum Adjacent {
    Other,
    Graphic,
    Ir136Spacing, // A single spacing byte in the T.101 III repertoire.
    DualUse(u8, u8),
    NationalLetter(u8, u8),
    Overstrike,
    Backspace,
}

impl Adjacent {
    pub(super) fn space(pending: super::Pending) -> Self {
        if pending == super::Pending::None {
            Self::Ir136Spacing
        } else {
            Self::Graphic
        }
    }

    pub(super) fn is_graphic(self) -> bool {
        !matches!(self, Self::Other | Self::Backspace)
    }

    pub(super) fn graphic(self, set: G0, octet: u8, plain: bool) -> Result<Self, BasicError> {
        if plain
            && matches!((set, octet), (G0::Ir6, 0x21..=0x7e)
            | (G0::Ir128, 0x21..=0x3f | 0x50..=0x7e))
        {
            return Ok(Self::Ir136Spacing);
        }
        if let G0::National646(chart @ (b'@' | b'R' | b'w' | b'x')) = set {
            if matches!(octet, 0x27 | 0x2c)
                || (octet == 0x22 && chart != b'R')
                || (octet == 0x5e && matches!(chart, b'@' | b'R'))
            {
                if matches!(self, Self::Backspace) {
                    return Err(BasicError::UnsupportedRepertoire);
                }
                return Ok(if plain {
                    Self::DualUse(chart, octet)
                } else {
                    Self::Overstrike
                });
            }
            if plain && octet.is_ascii_alphabetic() && !matches!(self, Self::Backspace) {
                return Ok(Self::NationalLetter(chart, octet));
            }
        }
        // LS0 can also restore G0 immediately before DELETE.
        Ok(if octet == 0x7f {
            Self::Other
        } else {
            Self::Graphic
        })
    }

    pub(super) fn backspace(self, rest: &[u8]) -> Result<(Self, &[u8]), BasicError> {
        // The middle byte was decoded as BS (not APB) by the active C0.
        // Consume only an adjacent single-byte operand in the same chart.
        if let Some((&next, tail)) = rest.split_first() {
            let pair = match self {
                Self::DualUse(chart, mark) => Some((chart, mark, next)),
                Self::NationalLetter(chart, base) => Some((chart, next, base)),
                _ => None,
            };
            if let Some((chart, mark, base)) = pair
                && national_pair(chart, mark, base)
            {
                return Ok((Self::Overstrike, tail));
            }
        }
        match self {
            Self::DualUse(..) | Self::Overstrike => Err(BasicError::UnsupportedRepertoire),
            _ => Ok((Self::Backspace, rest)),
        }
    }
}

// Single-accent profile: chart-specific punctuation and ordinary Latin
// letters only. Avoid the directly encoded é, É or ç where present.
fn national_pair(chart: u8, mark: u8, base: u8) -> bool {
    match mark {
        b'"' => chart != b'R' && b"EeIiUu".contains(&base),
        0x27 => (base == b'E' && chart != b'x') || (base == b'e' && chart == b'@'),
        b',' => base == b'C' || (base == b'c' && chart == b'@'),
        b'^' => matches!(chart, b'@' | b'R') && b"AaEeIiOoUu".contains(&base),
        _ => false,
    }
}

// ISO 5428:1980 §5.2 (IR 55): marks precede the letter in visual order.
// Recognise only the reviewed adjacent spellings. No normalisation, general
// Greek spelling check, or scan past a designation/shift is implied.
pub(super) fn ir55_cluster(first: u8, rest: &[u8]) -> Result<&[u8], BasicError> {
    let breathing = matches!(first, 0x25 | 0x26);
    let (has_accent, rest) = match rest {
        [0x21 | 0x22, tail @ ..] if breathing => (true, tail),
        _ => (false, rest),
    };
    let (subscript, rest) = match rest {
        [0x27, tail @ ..] if matches!(first, 0x21 | 0x22 | 0x24..=0x26) => (true, tail),
        _ => (first == 0x27, rest),
    };
    let Some((&base, tail)) = rest.split_first() else {
        return Err(BasicError::UnsupportedRepertoire);
    };
    // Both cases are 2 columns apart in this chart, including omega (5D/7D).
    let letter = base & !0x20;
    let vowel = matches!(letter, 0x41 | 0x46 | 0x4a | 0x4c | 0x52 | 0x59 | 0x5d);
    let valid = match first {
        0x21 | 0x22 => vowel,
        0x23 => matches!(letter, 0x4c | 0x59),
        0x24 => matches!(letter, 0x41 | 0x4a | 0x4c | 0x59 | 0x5d),
        0x25 | 0x26 => (vowel && base != 0x59) || (!has_accent && base == 0x75),
        0x27 => true, // restricted to the small subscript bases below
        _ => false,
    };
    if valid && (!subscript || matches!(base, 0x61 | 0x6a | 0x7d)) {
        Ok(tail)
    } else {
        Err(BasicError::UnsupportedRepertoire)
    }
}

// Match two adjacent cells in the same chart. IR 31's capital breathing
// marks (sheets 3.107–108) each occupy one cell even when accented.
// Neither these pairs nor the numeric signs validate whole words/numbers.
pub(super) fn greek_pair(selector: u8, first: u8, rest: &[u8]) -> Option<&[u8]> {
    let (&second, tail) = rest.split_first()?;
    let pair = match (selector, first, second) {
        (b'X', mark @ (0x35..=0x38 | 0x3b..=0x3e), capital) => match capital {
            b'A' | b'G' | b'I' | b'X' => true, // alpha, eta, iota, omega
            b'E' | b'O' => mark < 0x3d,        // no circumflex on epsilon or omicron
            b'T' => matches!(mark, 0x36 | 0x38 | 0x3c | 0x3e), // rough upsilon
            b'Q' => mark == 0x36,              // rho: unaccented rough breathing only
            _ => false,
        },
        // IR 31: both signs follow; 7C has no reviewed below-1000 use.
        (b'X', letter, 0x5e) => matches!(letter, 0x41..=0x58 | 0x61..=0x78 | 0x7a..=0x7b | 0x7d),
        (b'X', unit, 0x5f) => matches!(unit, 0x41..=0x48 | 0x61..=0x68 | 0x7a | 0x7d),
        // IR 55: the below-1000 sign follows; the thousands sign precedes.
        (b'S', letter, 0x34) => matches!(letter, 0x41..=0x42 | 0x44..=0x56 | 0x58..=0x5e
            | 0x61..=0x62 | 0x64..=0x76 | 0x78..=0x7e),
        (b'S', 0x35, unit) => matches!(unit, 0x41..=0x42 | 0x44..=0x4b | 0x61..=0x62 | 0x64..=0x6b),
        _ => false,
    };
    pair.then_some(tail)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Span {
    AnselLigature,
    AnselTilde,
    Din31624,
    Iso5426,
}

impl Span {
    pub(super) fn origin(self) -> G0 {
        match self {
            Self::AnselLigature | Self::AnselTilde => G0::Ir231,
            Self::Din31624 => G0::SpacingChart(b'O'),
            Self::Iso5426 => G0::SpacingChart(b'P'),
        }
    }

    pub(super) fn right(self, set: G0, octet: u8) -> bool {
        self.origin() == set
            && match self {
                Self::AnselLigature => octet == 0x6c,
                Self::AnselTilde => octet == 0x7b,
                // IR 38 and 53 share a left half between the two signs.
                Self::Din31624 | Self::Iso5426 => matches!(octet, 0x5e | 0x5f),
            }
    }
}

pub(super) fn bibliographic_letter(origin: G0, set: G0, octet: u8) -> bool {
    match (origin, set) {
        (G0::Ir231, G0::Ir6)
        | (G0::SpacingChart(b'P'), G0::National646(b'@') | G0::Ir6)
        | (G0::SpacingChart(b'O'), G0::National646(b'K')) => octet.is_ascii_alphabetic(),
        (G0::Ir231, G0::Ir231) => matches!(octet,
            0x21..=0x26 | 0x2c..=0x2d | 0x31..=0x36 | 0x38 | 0x3a | 0x3c..=0x3d),
        // Columns 6 and 7 hold letters; the same printed byte can be
        // a different letter after designation. Only IR 53 assigns IJ/ij.
        (G0::SpacingChart(b'O' | b'P'), _) if origin == set => {
            matches!(octet, 0x61..=0x62 | 0x68..=0x6a | 0x6c | 0x71..=0x73 | 0x75 | 0x78..=0x7c)
                || (set == G0::SpacingChart(b'P') && matches!(octet, 0x66 | 0x76))
        }
        _ => false,
    }
}

pub(super) fn graphic(set: G0, octet: u8) -> Result<(), BasicError> {
    match (set, octet) {
        // IR 59 CODAR-U: keep the nineteen vocalization signs outside the
        // spacing subset. They are assigned, not holes in the Arabic chart.
        (G0::SpacingChart(b'_'), 0x41..=0x53) => Err(BasicError::UnsupportedRepertoire),
        (G0::SpacingChart(b'_'), 0x21..=0x40 | 0x54..=0x7e)
        // IR 68 APL workspace interchange fills all 94 graphic positions.
        | (G0::SpacingChart(b'e'), 0x21..=0x7e) => Ok(()),
        // IR 38 (DIN 31624) and IR 53 (ISO 5426): the split ligature
        // signs and other non-spacing marks are assigned; 5/12 is not.
        (G0::SpacingChart(b'O' | b'P'), 0x40..=0x5b | 0x5d..=0x5f) => {
            Err(BasicError::UnsupportedRepertoire)
        }
        (
            G0::SpacingChart(b'O' | b'P'),
            0x21..=0x32
            | 0x36..=0x3f
            | 0x61..=0x62
            | 0x68..=0x6a
            | 0x6c
            | 0x71..=0x73
            | 0x75
            | 0x78..=0x7c,
        )
        | (G0::SpacingChart(b'O'), 0x34..=0x35)
        | (G0::SpacingChart(b'P'), 0x66 | 0x76) => Ok(()),
        // IR 39 has different holes in its upper- and lowercase columns.
        (
            G0::SpacingChart(b'M'),
            0x22..=0x25
            | 0x27..=0x28
            | 0x2a..=0x2d
            | 0x2f
            | 0x32..=0x35
            | 0x37..=0x38
            | 0x3a..=0x3d
            | 0x3f..=0x40
            | 0x47
            | 0x49..=0x4b
            | 0x4f..=0x51
            | 0x53
            | 0x55..=0x57
            | 0x59..=0x5b
            | 0x5d
            | 0x5f..=0x61
            | 0x63..=0x67
            | 0x70..=0x71
            | 0x73..=0x7e,
        ) => Ok(()),
        // IR 90 ISO 6937/2 supplementary set, spacing cells only.
        (
            G0::SpacingChart(b'l'),
            0x21..=0x25 | 0x27 | 0x29..=0x3f | 0x50..=0x55 | 0x5c..=0x64 | 0x66..=0x7e,
        ) => Ok(()),
        // UK teletext (47), CCITT mosaic (71), T.101 mosaic-1 (137)
        // and the enlarged chart sharing IR 72's designation (173).
        (G0::SpacingChart(b'V' | b'c'), 0x21..=0x7e)
        | (G0::SpacingChart(b'y'), 0x21..=0x3f | 0x60..=0x6d | 0x70..=0x7d)
        | (G0::SpacingChart(b'd'), 0x21..=0x2d | 0x2f..=0x7d) => Ok(()),
        // IR 70 (revised) and IR 99. Column 4 contains non-spacing
        // marks, except for the two unassigned positions in IR 70.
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
