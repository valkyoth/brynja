//! ISO-IR 77 CSI subset, ECMA-48:1979 Tables 2–3 and §§4.4, 7.2.
//! Recognise boundaries only. Counts never index memory or affect the host.
use super::{Adjacent, BasicError};

// ISO-IR 77, DCS/OSC/PM/APC: these are bit combinations, not characters
// decoded with the surrounding G0/G1 or C0. Do not execute, normalize or
// scan past a bad octet looking for a later terminator.
pub(super) fn command_string(bytes: &[u8]) -> Result<&[u8], BasicError> {
    let end = bytes
        .iter()
        .position(|b| !matches!(b, 0x08..=0x0d | 0x20..=0x7e))
        .ok_or(BasicError::UnsupportedRepertoire)?;
    match bytes.get(end..) {
        Some([0x9c, tail @ ..]) => Ok(tail),
        _ => Err(BasicError::UnsupportedRepertoire),
    }
}

fn positive(digits: &[u8]) -> bool {
    digits.iter().any(|&b| b != b'0')
}

fn coordinate(digits: &[u8]) -> bool {
    digits.is_empty() || positive(digits)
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

pub(super) fn sequence(bytes: &[u8], previous: Adjacent) -> Result<&[u8], BasicError> {
    let unsupported = BasicError::UnsupportedRepertoire;
    let end = bytes
        .iter()
        .position(|b| !b.is_ascii_digit() && *b != b';')
        .ok_or(unsupported)?;
    let (params, command) = bytes.split_at(end);
    let (space, final_and_rest) = match command.strip_prefix(b" ") {
        Some(rest) => (true, rest),
        None => (false, command),
    };
    let (&code, tail) = final_and_rest.split_first().ok_or(unsupported)?;
    let mut fields = params.split(|&b| b == b';');
    let first = fields.next().ok_or(unsupported)?;
    let second = fields.next();
    let single = second.is_none();
    let pair = fields.next().is_none();

    // Selective functions may carry several selectors (§4.4.2.2); validate
    // all fields, including empty interior/trailing defaults. Reserved and
    // private values are never silently skipped.
    let list = |allowed: fn(u8) -> bool| {
        params
            .split(|&b| b == b';')
            .all(|field| selector(field).is_some_and(allowed))
    };
    let admitted = match (space, code) {
        (
            false,
            b'@'..=b'F' | b'I' | b'L' | b'M' | b'P' | b'S'..=b'V' | b'X'..=b'Z' | b'a' | b'e',
        )
        | (true, b'@' | b'A') => single,
        (false, b'J' | b'K' | b'N' | b'O') => list(|n| n <= 2), // ED/EL/EF/EA
        (false, b'G' | b'`' | b'd') => single && coordinate(first),
        (false, b'H' | b'R' | b'f') => pair && coordinate(first) && second.is_none_or(coordinate),
        // REP: graphic predecessor only. Never count the introducing
        // designation, incomplete graphic, preceding control or a REP itself.
        (false, b'b') => single && previous.is_graphic(),
        (false, b'c') => single && !positive(first), // DA solicitation only, not a device ID.
        (false, b'W' | b'n') => list(|n| n <= 6),    // CTC / DSR
        (false, b'g') => list(|n| n <= 4),           // TBC
        (false, b'o') => list(|n| n <= 9),           // DAQ
        (false, b'i') => list(|n| n <= 7),           // MC
        (false, b'Q') => list(|n| n <= 3),           // SEE
        (false, b'h' | b'l') => list(|n| matches!(n, 1..=7 | 10..=19)), // SM/RM: no default
        (false, b'm') => list(|n| matches!(n, 0..=8 | 10..=20 | 30..=37 | 40..=47)), // SGR
        (true, b'F') => list(|n| n <= 8),            // JFY
        (true, b'H') => list(|n| n <= 5),            // QUAD
        (true, b'I') => list(|n| matches!(n, 1..=5)), // SSU: no default
        (true, b'C' | b'E') => single && positive(first), // GSS/TSS: no default
        (true, b'G') => pair && positive(first) && second.is_some_and(positive), // SPI
        // GSM and FNT allow both defaults. When supplying just one explicit
        // value keep the separator for the other (§4.4.2.1). For FNT we do
        // not claim to validate non-default registry-assigned font IDs.
        (true, b'B') => pair && (params.is_empty() || second.is_some()), // GSM
        (true, b'D') => {
            pair && (params.is_empty() || second.is_some())
                && selector(first).is_some_and(|n| n <= 9)
                && second.is_none_or(|f| !positive(f))
        }
        _ => false,
    };
    if admitted { Ok(tail) } else { Err(unsupported) }
}
