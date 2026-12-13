//! Graphic and combining-mark syntax for both codecs.

use super::{RegisteredError, RegisteredKind};
mod bliss;
pub mod charts;
mod g1;
mod graphics;
mod greek;
pub mod ir107;
pub mod ir73;
pub mod ir77;
mod multibyte;
mod stacks;

const INVALID: RegisteredError = RegisteredError::InvalidCharacterString;

use graphics::{Adjacent, G0, accented, graphic, greek_accent};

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
    Stack(stacks::Stack),
    X3110Mark(u8), // IR 99 and its replacement IR 128, not their spacing charts.
}

impl Pending {
    fn graphic(self, set: G0, octet: u8) -> Result<Self, RegisteredError> {
        if let Self::Stack(stack) = self {
            return stack.consume(set, octet);
        }
        if self == Self::None
            && let Some(result) = stacks::Stack::start(set, octet)
        {
            return result;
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
                _ => Err(RegisteredError::UnsupportedRepertoire),
            };
        }
        if let Self::X3110Mark(mark) = self {
            // Table 27 overlays on non-SPACE graphics are presentation
            // combinations, not additional Table 18 repertoire characters.
            if matches!(mark, 0x40 | 0x49 | 0x4c) || !matches!(set, G0::Ir6 | G0::Ir102) {
                return Err(RegisteredError::UnsupportedRepertoire);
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
                Err(RegisteredError::UnsupportedRepertoire)
            }
            (G0::Ir103, 0x4c) if self == Self::None => Ok(Self::Underline),
            // An accent can itself be underlined. Its base completes both.
            (G0::Ir103, 0x41..=0x48 | 0x4a..=0x4b | 0x4d..=0x4f) => Ok(Self::Accent(octet)),
            _ => graphic(set, octet).map(|()| Self::None),
        }
    }

    fn consume(self, set: G0, first: u8, rest: &[u8]) -> Result<(Self, &[u8]), RegisteredError> {
        if self == Self::None
            && let G0::SpacingChart(selector @ (b'X' | b'S')) = set
        {
            if selector == b'S' && matches!(first, 0x21..=0x27) {
                return Ok((Self::None, greek::ir55(first, rest)?));
            }
            if selector == b'X' && matches!(first, 0x21..=0x2f | 0x35..=0x38 | 0x3b..=0x3e) {
                return Ok((Self::None, greek::ir31(first, rest)?));
            }
            if let Some(tail) = greek::numeral(selector, first, rest) {
                return Ok((Self::None, tail));
            }
        }
        if let G0::Multibyte(set) = set {
            let (&second, remaining) = rest.split_first().ok_or(INVALID)?;
            let remaining = set.consume_pair(first, second, remaining)?;
            if self != Self::None {
                return Err(RegisteredError::UnsupportedRepertoire);
            }
            Ok((Self::None, remaining))
        } else {
            Ok((self.graphic(set, first)?, rest))
        }
    }

    fn control(self) -> Result<(), RegisteredError> {
        match self {
            Self::None | Self::Underline => Ok(()),
            _ => Err(INVALID),
        }
    }

    fn space(self) -> Result<Self, RegisteredError> {
        match self {
            Self::Stack(_) => Err(RegisteredError::UnsupportedRepertoire),
            Self::Ir70Accent(0x40) => Err(INVALID), // Greek-only; no SPACE base.
            // ISO 6937-2:1983 permits all thirteen mark + SPACE forms,
            // including the deprecated alternatives for grave, circumflex
            // and tilde. X.690 §11.4 does not replace the chosen register.
            Self::Iso6937Part2Accent(_) | Self::Ir70Accent(_) => Ok(Self::None),
            // ISO 6937:1994 §8.3(b) specifies the single-byte IR 6 forms instead.
            Self::Ir156Accent(0x41 | 0x43 | 0x44) => Err(INVALID),
            _ => Ok(Self::None),
        }
    }
}

fn g0_designation(
    kind: RegisteredKind,
    intermediate: u8,
    rest: &[u8],
) -> Result<(G0, &[u8]), RegisteredError> {
    use RegisteredKind::{
        GeneralString, GraphicString, ObjectDescriptor, TeletexString, VideotexString,
    };
    if intermediate != b'(' {
        let (set, tail) = multibyte::designation(kind, intermediate, rest)?;
        return Ok((G0::Multibyte(set), tail));
    }
    let (&selector, rest) = rest.split_first().ok_or(INVALID)?;
    Ok(match selector {
        b'!' => {
            let (&final_byte, rest) = rest.split_first().ok_or(INVALID)?;
            let next = match final_byte {
                b'@' => G0::Ir150,
                b'A'..=b'F'
                    if !matches!(kind, GraphicString | ObjectDescriptor | GeneralString) =>
                {
                    return Err(INVALID);
                }
                b'A' => G0::Ir151,
                b'B' => G0::Ir170,
                b'C' => G0::Ir207,
                b'D' => G0::Ir230,
                b'E' => G0::Ir231,
                b'F' => G0::Ir232,
                _ => return Err(RegisteredError::UnsupportedRepertoire),
            };
            (next, rest)
        }
        b'B' if kind != VideotexString => (G0::Ir6, rest),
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
        // Keep each ISO 646 edition distinct even when its chart is full.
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
        _ => return Err(RegisteredError::UnsupportedRepertoire),
    })
}
