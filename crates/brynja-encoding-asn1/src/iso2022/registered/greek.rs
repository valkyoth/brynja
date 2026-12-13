//! Distinct ISO-IR 31 and 55 encodings. Validate the mark(s) and the
//! following letter as one operand. Never normalise one chart to the other.
use super::RegisteredError;

const UNSUPPORTED: RegisteredError = RegisteredError::UnsupportedRepertoire;

// In both charts, letter case differs by one column bit. Test the original
// octet as well where a sign is specific to one case.
fn base(rest: &[u8], valid: impl FnOnce(u8, u8) -> bool) -> Result<&[u8], RegisteredError> {
    let (&letter, tail) = rest.split_first().ok_or(UNSUPPORTED)?;
    if valid(letter, letter & !0x20) {
        Ok(tail)
    } else {
        Err(UNSUPPORTED)
    }
}

// ISO 5428:1980 §5.2: visual order, including iota subscript *before* a
// capital even though it prints to its right. IR 55 notes 3/4 and the ISO
// table specify smooth at 2/5, rough at 2/6; don't rely on the Latin names.
pub(super) fn ir55(first: u8, rest: &[u8]) -> Result<&[u8], RegisteredError> {
    let (mark, accent, rest) = match (first, rest) {
        // The circumflex is *above* the breathing or diaeresis.
        (0x24, [next @ (0x23 | 0x25 | 0x26), tail @ ..]) => (*next, true, tail),
        // The breathing precedes a grave or acute; dialytika can flank it.
        (0x23 | 0x25 | 0x26, [0x21 | 0x22, tail @ ..]) => (first, true, tail),
        _ => (first, false, rest),
    };
    let (below, rest) = match rest {
        [0x27, tail @ ..] if !matches!(mark, 0x23 | 0x27) => (true, tail),
        _ => (first == 0x27, rest),
    };
    base(rest, |byte, letter| {
        if below && !matches!(letter, b'A' | b'J' | b']') {
            return false;
        }
        let long = matches!(letter, b'A' | b'J' | b'L' | b'Y' | b']');
        let vowel = long || (first != 0x24 && matches!(letter, b'F' | b'R'));
        match mark {
            0x21 | 0x22 | 0x24 => vowel,
            0x23 => matches!(letter, b'L' | b'Y'),
            0x25 => (vowel && byte != b'Y') || (!accent && byte == b'u'),
            0x26 => vowel || (!accent && letter == b'U'),
            0x27 => true, // bases checked above
            _ => false,
        }
    })
}

// IR 31 sheets 3.107–108 encode breathing + accent as ONE mark, in
// different cells for each case. 2/3 and 2/15 also encode diaeresis.
pub(super) fn ir31(first: u8, rest: &[u8]) -> Result<&[u8], RegisteredError> {
    let (below, rest) = match rest {
        [0x2a, tail @ ..] if first != 0x2a => (true, tail),
        [0x29, tail @ ..] if first == 0x24 => {
            return base(tail, |_, letter| matches!(letter, b'I' | b'T'));
        }
        _ => (first == 0x2a, rest),
    };
    base(rest, |byte, letter| {
        if below && !matches!(letter, b'A' | b'G' | b'X') {
            return false;
        }
        let long = matches!(letter, b'A' | b'G' | b'I' | b'T' | b'X');
        let vowel = long || matches!(letter, b'E' | b'O');
        match first {
            0x21 | 0x22 => vowel,
            0x23 | 0x29 | 0x2f => matches!(letter, b'I' | b'T'),
            0x24 => long,
            0x25 | 0x26 => (vowel && byte != letter) || byte == b'q',
            0x27 | 0x28 | 0x2b | 0x2c => vowel && byte != letter,
            0x2d | 0x2e => long && byte != letter,
            0x2a => true, // bases checked above
            0x35..=0x38 | 0x3b..=0x3e => match byte {
                b'A' | b'G' | b'I' | b'X' => true,
                b'E' | b'O' => first < 0x3d,
                b'T' => matches!(first, 0x36 | 0x38 | 0x3c | 0x3e),
                b'Q' => first == 0x36,
                _ => false,
            },
            _ => false,
        }
    })
}

// The signs are chart-specific; don't infer numeric values or word boundaries.
pub(super) fn numeral(selector: u8, first: u8, rest: &[u8]) -> Option<&[u8]> {
    let (&second, tail) = rest.split_first()?;
    let pair = match (selector, first, second) {
        // IR 31: both signs follow; 7C has no reviewed below-1000 use.
        (b'X', letter, 0x5e) => matches!(letter, 0x41..=0x58 | 0x61..=0x78 | 0x7a..=0x7b | 0x7d),
        (b'X', unit, 0x5f) => matches!(unit, 0x41..=0x48 | 0x61..=0x68 | 0x7a | 0x7c..=0x7d),
        // IR 55: the below-1000 sign follows; the thousands sign precedes.
        (b'S', letter, 0x34) => matches!(letter, 0x41..=0x42 | 0x44..=0x56 | 0x58..=0x5e
            | 0x61..=0x62 | 0x64..=0x76 | 0x78..=0x7e),
        (b'S', 0x35, unit) => matches!(unit, 0x41..=0x42 | 0x44..=0x4b | 0x61..=0x62 | 0x64..=0x6b),
        _ => false,
    };
    pair.then_some(tail)
}
