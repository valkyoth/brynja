//! ISO-IR 56/77 CSI: ISO 6429:1983 Tables 2–3, §§5.3–5.4 and ECMA-48:1984 §8.2.
//! Recognise boundaries only. Counts never index memory or affect the host.
use super::{RegisteredError, charts::Adjacent};

// ISO-IR 77, DCS/OSC/PM/APC: these are bit combinations, not characters
// decoded with the surrounding G0/G1 or C0. Do not execute, normalize or
// scan past a bad octet looking for a later terminator.
/// Consume an IR 77 command string, returning the suffix after its terminator.
pub fn command_string(bytes: &[u8]) -> Result<&[u8], RegisteredError> {
    let end = bytes
        .iter()
        .position(|b| !matches!(b, 0x08..=0x0d | 0x20..=0x7e))
        .ok_or(RegisteredError::UnsupportedRepertoire)?;
    match bytes.get(end..) {
        Some([0x9c, tail @ ..]) => Ok(tail),
        _ => Err(RegisteredError::UnsupportedRepertoire),
    }
}

fn positive(digits: &[u8]) -> bool {
    digits.iter().any(|&b| b != b'0')
}

// ISO 6429:1983 §5.3 reserves unassigned column 4–6 finals, even
// with private parameters. Column 7 (except DELETE) is private, with
// or without intermediates. Nothing outside an agreed envelope is eaten.
fn standard_final(intermediates: &[u8], code: u8) -> bool {
    match intermediates {
        b"" => matches!(code, b'@'..=b'Z' | b'`'..=b'o'),
        b" " => matches!(code, b'@'..=b'I' | b'N'..=b'R'),
        _ => false,
    }
}

// Called only for a decimal field. Whitelist short selectors without parsing
// an attacker-sized integer. Empty/all-zero returns zero; callers decide
// whether a default is admitted for this function.
fn selector(digits: &[u8]) -> Option<u8> {
    let mut significant = digits.iter().copied().skip_while(|&b| b == b'0');
    match (significant.next(), significant.next(), significant.next()) {
        (None, _, _) => Some(0),
        (Some(a), None, _) => a.checked_sub(b'0'),
        (Some(a), Some(b), None) => a
            .checked_sub(b'0')?
            .checked_mul(10)?
            .checked_add(b.checked_sub(b'0')?),
        _ => None,
    }
}

/// Consume control sequence operands and return the unconsumed suffix.
pub fn sequence(bytes: &[u8], previous: Adjacent, private: bool) -> Result<&[u8], RegisteredError> {
    let unsupported = RegisteredError::UnsupportedRepertoire;
    let end = bytes
        .iter()
        .position(|b| !(0x30..=0x3f).contains(b))
        .ok_or(unsupported)?;
    let (params, command) = bytes.split_at(end);
    let at = command
        .iter()
        .position(|b| !(0x20..=0x2f).contains(b))
        .ok_or(unsupported)?;
    let (intermediates, final_and_rest) = command.split_at(at);
    let (&code, tail) = final_and_rest.split_first().ok_or(unsupported)?;
    let agreed_params = matches!(params.first(), Some(0x3c..=0x3f));
    if !agreed_params && !params.iter().all(|b| b.is_ascii_digit() || *b == b';') {
        return Err(unsupported);
    }
    if private && matches!(code, 0x70..=0x7e) {
        return Ok(tail);
    }
    if !standard_final(intermediates, code) {
        return Err(unsupported);
    }
    if agreed_params {
        return if private { Ok(tail) } else { Err(unsupported) };
    }
    let space = !intermediates.is_empty();
    let mut fields = params.split(|&b| b == b';');
    let first = fields.next().ok_or(unsupported)?;
    let second = fields.next();
    let single = second.is_none();
    let pair = fields.next().is_none();

    // Empty and zero numeric fields select the default. §5.4.1(h)
    // permits omission of the last separator for a trailing default.
    let all = || params.split(|&b| b == b';');
    let list = |allowed: fn(u8) -> bool| all().all(|field| selector(field).is_some_and(allowed));
    let admitted = match (space, code) {
        (
            false,
            b'@'..=b'G'
            | b'I'
            | b'L'
            | b'M'
            | b'P'
            | b'S'..=b'V'
            | b'X'..=b'Z'
            | b'`'
            | b'a'
            | b'd'
            | b'e'
            | b'j'
            | b'k',
        )
        | (true, b'@' | b'A' | b'P'..=b'R') => single,
        (false, b'J' | b'K' | b'N' | b'O') => list(|n| n <= 2), // ED/EL/EF/EA
        (false, b'H' | b'R' | b'f') => pair,
        // REP, §8.2.65: unlike ECMA-48:1979, a control predecessor
        // has undefined effect. Do not execute or recursively repeat.
        (false, b'b') => single && previous.is_graphic(),
        // DA(s...): no identifier registry is defined by this grammar.
        // Parameters are opaque decimal identifiers, zero solicits a reply.
        (false, b'c') => true,
        (false, b'W' | b'n') => list(|n| n <= 6), // CTC / DSR
        (false, b'g') => list(|n| n <= 4),        // TBC
        (false, b'o') => list(|n| n <= 10),       // DAQ
        (false, b'i') => list(|n| n <= 7),        // MC
        (false, b'Q') => list(|n| n <= 3),        // SEE
        (false, b'h' | b'l') => list(|n| matches!(n, 1..=7 | 10..=19 | 21)), // SM/RM: no default
        (false, b'm') => list(|n| matches!(n, 0..=25 | 27..=37 | 39..=47 | 49)), // SGR
        (true, b'F') => list(|n| n <= 8),         // JFY
        (true, b'H') => list(|n| n <= 5),         // QUAD
        (true, b'I') => list(|n| matches!(n, 1..=4)), // SSU: no default
        (true, b'C' | b'E') => single && positive(first), // GSS/TSS: no default
        (true, b'G') => pair && positive(first) && second.is_some_and(positive), // SPI
        (true, b'B') => pair,                     // GSM
        // FNT: only the font slot is enumerated. The second field is
        // a decimal identifier; a DER reader cannot look up a font.
        (true, b'D') => pair && selector(first).is_some_and(|n| n <= 9),
        (true, b'N') => all().all(positive), // HTSA: no default
        (true, b'O') => list(|n| matches!(n, 1 | 2)), // IDCS
        _ => false,
    };
    if admitted { Ok(tail) } else { Err(unsupported) }
}
