//! Reviewed ISO 2022 graphics and initial controls, X.680 Table 8 / §48 and X.690 Table 3 / §11.4.

use super::{Asn1Error, BasicError, BasicType};
mod c0;
mod c1;
mod g1;
mod graphics;
mod ir107;
mod ir108;
mod ir73;
mod ir77;
mod multibyte;
mod stacks;

#[cfg(test)]
mod marks_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod videotex_tests;

const INVALID: BasicError = BasicError::Value(Asn1Error::InvalidCharacterString);

use graphics::{Adjacent, G0, Span, accented, bibliographic_letter, graphic, greek_accent};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Pending {
    None,
    Underline,
    Ir90Underline,
    Ir142Underline,
    Accent(u8),
    Iso6937Part2Accent(u8), // IR 90 and IR 142 both specify the 1983 rules.
    Ir156Accent(u8),
    Ir70Accent(u8),
    Iso5426Accent(u8, Option<u8>),
    Din31624Accent(u8),
    AnselAsciiBase(u8, u8),
    Letter(G0),
    FirstLetter(Span),
    RightHalf(Span),
    X3110Mark(u8), // IR 99 and its replacement IR 128, not their spacing charts.
}

impl Pending {
    fn graphic(self, set: G0, octet: u8) -> Result<Self, BasicError> {
        match self {
            Self::Din31624Accent(mark)
                if set == G0::National646(b'K') && graphics::din31624_letter(mark, octet) =>
            {
                return Ok(Self::None);
            }
            Self::Iso5426Accent(mark, None)
                if set == G0::SpacingChart(b'P')
                    && !graphics::iso5426_bases(mark, Some(octet)).is_empty() =>
            {
                return Ok(Self::Iso5426Accent(mark, Some(octet)));
            }
            Self::Iso5426Accent(mark, second)
                if matches!(set, G0::National646(b'@') | G0::Ir6)
                    && graphics::iso5426_letter(mark, second, octet) =>
            {
                return Ok(Self::None);
            }
            Self::AnselAsciiBase(a, b)
                if set == G0::Ir6 && stacks::above(a, b).contains(&octet.to_ascii_uppercase()) =>
            {
                return Ok(Self::None);
            }
            Self::Letter(origin) if bibliographic_letter(origin, set, octet) => {
                return Ok(Self::None);
            }
            Self::FirstLetter(span) if bibliographic_letter(span.origin(), set, octet) => {
                return Ok(Self::RightHalf(span));
            }
            Self::RightHalf(span) if span.right(set, octet) => {
                return Ok(Self::Letter(span.origin()));
            }
            Self::Iso5426Accent(..)
            | Self::Din31624Accent(_)
            | Self::AnselAsciiBase(..)
            | Self::Letter(_)
            | Self::FirstLetter(_)
            | Self::RightHalf(_) => {
                return Err(BasicError::UnsupportedRepertoire);
            }
            _ => (),
        }
        if set == G0::SpacingChart(b'l') && matches!(self, Self::None | Self::Ir90Underline) {
            return match octet {
                0x41..=0x48 | 0x4a..=0x4b | 0x4d..=0x4f => Ok(Self::Iso6937Part2Accent(octet)),
                0x4c if self == Self::None => Ok(Self::Ir90Underline),
                _ => graphic(set, octet).map(|()| Self::None),
            };
        }
        if matches!(self, Self::Ir90Underline | Self::Ir142Underline) {
            return match set {
                G0::National646(b'@') | G0::Ir6 => graphic(set, octet).map(|()| Self::None),
                _ => Err(BasicError::UnsupportedRepertoire),
            };
        }
        if let Self::X3110Mark(mark) = self {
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
        if let Self::Iso6937Part2Accent(mark) | Self::Ir156Accent(mark) | Self::Ir70Accent(mark) =
            self
        {
            if matches!(self, Self::Ir70Accent(_)) && set == G0::Ir150 {
                return if greek_accent(mark, octet)
                    || (mark == 0x40 && matches!(octet, b'i' | b'u'))
                {
                    Ok(Self::None)
                } else {
                    Err(INVALID)
                };
            }
            let basic_latin = set == G0::Ir6
                || (!matches!(self, Self::Ir156Accent(_)) && set == G0::National646(b'@'));
            return if basic_latin && accented(mark, octet) {
                Ok(Self::None)
            } else {
                Err(INVALID)
            };
        }
        if let Self::Accent(mark) = self {
            let allowed = match set {
                G0::Ir6 | G0::Ir102 => accented(mark, octet),
                // T.61 fig. E-2. The octets are IR 150 letters, not ASCII.
                G0::Ir150 => greek_accent(mark, octet),
                _ => false,
            };
            return if allowed {
                Ok(Self::None)
            } else {
                Err(INVALID)
            };
        }
        match (set, octet) {
            (G0::Ir231, 0x60..=0x6a | 0x6d..=0x79 | 0x7e) if self == Self::None => {
                Ok(Self::Letter(G0::Ir231))
            }
            (G0::Ir231, 0x6b) if self == Self::None => Ok(Self::FirstLetter(Span::AnselLigature)),
            (G0::Ir231, 0x7a) if self == Self::None => Ok(Self::FirstLetter(Span::AnselTilde)),
            (G0::SpacingChart(b'O'), 0x5d) if self == Self::None => {
                Ok(Self::FirstLetter(Span::Din31624))
            }
            (G0::SpacingChart(b'O'), mark)
                if self == Self::None && graphics::din31624_mark(mark) =>
            {
                Ok(Self::Din31624Accent(mark))
            }
            (G0::SpacingChart(b'P'), 0x5d) if self == Self::None => {
                Ok(Self::FirstLetter(Span::Iso5426))
            }
            (G0::SpacingChart(b'P'), _)
                if self == Self::None && !graphics::iso5426_bases(octet, None).is_empty() =>
            {
                Ok(Self::Iso5426Accent(octet, None))
            }
            (G0::Ir128 | G0::SpacingChart(b't'), 0x40..=0x4f) if self == Self::None => {
                Ok(Self::X3110Mark(octet))
            }
            (G0::SpacingChart(b'b'), 0x40..=0x48 | 0x4a..=0x4b | 0x4d..=0x4f)
                if self == Self::None =>
            {
                Ok(Self::Ir70Accent(octet))
            }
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
        if self == Self::None
            && let G0::SpacingChart(selector @ (b'X' | b'S')) = set
        {
            if selector == b'S' && matches!(first, 0x21..=0x27) {
                return Ok((Self::None, graphics::ir55_cluster(first, rest)?));
            }
            if let Some(tail) = graphics::greek_pair(selector, first, rest) {
                return Ok((Self::None, tail));
            }
        }
        if let G0::Multibyte(set) = set {
            let (&second, remaining) = rest.split_first().ok_or(INVALID)?;
            set.check_pair(first, second)?;
            if self != Self::None {
                return Err(BasicError::UnsupportedRepertoire);
            }
            Ok((Self::None, remaining))
        } else {
            let next = self.graphic(set, first)?;
            if set == G0::Ir231 {
                Ok(stacks::ansel(self, next, first, rest))
            } else {
                Ok((next, rest))
            }
        }
    }

    fn control(self) -> Result<(), BasicError> {
        match self {
            Self::None | Self::Underline => Ok(()),
            _ => Err(INVALID),
        }
    }

    fn space(self) -> Result<Self, BasicError> {
        match self {
            Self::Iso5426Accent(..)
            | Self::Din31624Accent(_)
            | Self::AnselAsciiBase(..)
            | Self::Letter(_)
            | Self::FirstLetter(_)
            | Self::RightHalf(_) => Err(BasicError::UnsupportedRepertoire),
            // ISO 6937-2:1983 permits but deprecates the two-byte alternatives.
            Self::Ir70Accent(0x40) => Err(INVALID), // Greek-only; no SPACE base.
            Self::Iso6937Part2Accent(0x41 | 0x43 | 0x44) | Self::Ir70Accent(0x41 | 0x43 | 0x44) => {
                Err(BasicError::UnsupportedRepertoire)
            }
            // ISO 6937:1994 §8.3(b) specifies the single-byte IR 6 forms instead.
            Self::Ir156Accent(0x41 | 0x43 | 0x44) => Err(INVALID),
            _ => Ok(Self::None),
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
    let mut area = c1::Area::Outside;
    let mut ir108_entry = ir108::Entry::Default;
    let mut adjacent = Adjacent::Other;
    while let Some((&octet, rest)) = bytes.split_first() {
        bytes = rest;
        let previous = adjacent;
        let plain = pending == Pending::None;
        adjacent = Adjacent::Other;
        if area.delimiter(
            (supplementary, primary),
            octet,
            rest,
            pending,
            matches!(g1, State::Left(_)),
            previous,
        )? {
            continue;
        }
        if let (State::Left(set), 0x20..=0x7f) = (g1, octet) {
            if !set.accepts_prefix(pending, octet | 0x80) {
                return Err(INVALID);
            }
            pending = set.left_graphic(octet)?;
            adjacent = g1.adjacency();
            continue;
        }
        match octet {
            // SPACE is independent of G0: it can be underlined or turn a
            // pending diacritic into its separate graphic (T.61 §4.1.3.1).
            0x20 => {
                adjacent = Adjacent::space(pending);
                pending = pending.space()?;
            }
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
                adjacent = g1.adjacency();
            }
            0x0f if primary.locking_shifts() => {
                let State::Left(set) = g1 else {
                    return Err(BasicError::UnsupportedRepertoire);
                };
                let (&first, remaining) = rest.split_first().ok_or(INVALID)?;
                let space = Adjacent::space(pending);
                (pending, bytes) = match first {
                    0x20 => (pending.space()?, remaining),
                    0x21..=0x7e => pending.consume(current, first, remaining)?,
                    0x7f if has_delete && pending == Pending::None => (Pending::None, remaining),
                    _ => return Err(INVALID),
                };
                adjacent = if first == 0x20 {
                    space
                } else {
                    previous.graphic(current, first, plain)?
                };
                g1 = State::Saved(set);
            }
            // ESC has its own parser below, even when no C0 set is designated.
            0x00..=0x1a | 0x1c..=0x1f => {
                bytes = primary.consume(octet, rest, pending, previous)?;
                if primary.is_backspace(octet) {
                    (adjacent, bytes) = previous.backspace(bytes)?;
                }
            }
            0x80..=0x9f => {
                bytes = supplementary.consume(octet, rest, pending, (current, g1), previous)?
            }
            0x7f if has_delete && pending == Pending::None => (),
            0x1b => {
                let (&intermediate, rest) = rest.split_first().ok_or(INVALID)?;
                if intermediate == b'!' {
                    if kind != GeneralString || pending != Pending::None {
                        return Err(BasicError::UnsupportedRepertoire);
                    }
                    (primary, bytes) = primary.replace(rest, previous)?;
                    adjacent = previous;
                    continue;
                }
                if intermediate == b'%' {
                    if kind != VideotexString || pending != Pending::None {
                        return Err(BasicError::UnsupportedRepertoire);
                    }
                    // This is a whole coding system, not a G0 replacement.
                    // On standard return the outer G0, G1 and C1 stay intact.
                    (ir108_entry, bytes) = ir108::segment(rest, ir108_entry)?;
                    continue;
                }
                if let Some((next, tail)) = c1::Set::designation(intermediate, rest)? {
                    (supplementary, bytes) = supplementary.replace(next, tail, kind, pending)?;
                    // This designation selects the filing marker, not a new text operand.
                    if bytes.first().is_some_and(|&b| next.filing_operand(b)) {
                        adjacent = previous;
                    }
                    continue;
                }
                if intermediate == b'-' {
                    if pending != Pending::None {
                        return Err(BasicError::UnsupportedRepertoire);
                    }
                    (g1, pending, bytes) = g1::designate(kind, g1, primary.locking_shifts(), rest)?;
                    adjacent = g1.adjacency();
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
                        | b'M'..=b'Q'
                        | b'S'
                        | b'U'..=b'V'
                        | b'W'..=b'X'
                        | b'['..=b'_'
                        | b'b'..=b'c'
                        | b'e'
                        | b'j'
                        | b'l'..=b't'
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
                        id @ (b'@'..=b'A'
                        | b'G'..=b'H'
                        | b'J'..=b'L'
                        | b'R'
                        | b'T'
                        | b'Y'..=b'Z'
                        | b'`'..=b'a'
                        | b'f'..=b'i'
                        | b'w'..=b'x'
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
                adjacent = previous.graphic(next, first, plain)?;
                current = next;
            }
            0x21..=0x7e => {
                (pending, bytes) = pending.consume(current, octet, rest)?;
                adjacent = previous.graphic(current, octet, plain)?;
            }
            0x7f => return Err(INVALID),
            0xa0..=0xff => {
                let State::Right(set) = g1 else {
                    return Err(BasicError::UnsupportedRepertoire);
                };
                if !set.accepts_prefix(pending, octet) {
                    return Err(BasicError::UnsupportedRepertoire);
                }
                pending = set.graphic(octet)?;
                adjacent = g1.adjacency();
            }
        }
    }
    if pending == Pending::None && area.may_finish(adjacent) {
        Ok(())
    } else {
        Err(INVALID)
    }
}
