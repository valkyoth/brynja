//! Teletex presentation controls (T.61 §§3.3.3.4, 4.2.4.2 and Annexes D/E).
use super::BasicError;

pub(super) fn sequence(bytes: &[u8]) -> Result<&[u8], BasicError> {
    let unsupported = BasicError::UnsupportedRepertoire;
    // At most five different rendition aspects, each at most two digits,
    // and four separators. No other admitted command needs more parameters.
    let end = bytes
        .iter()
        .take(15)
        .position(|&b| !b.is_ascii_digit() && b != b';')
        .ok_or(unsupported)?;
    let (params, command) = bytes.split_at_checked(end).ok_or(unsupported)?;
    match command {
        [b'm', rest @ ..] if rendition(params) => Ok(rest),
        [b' ', final_byte, rest @ ..] => {
            let allowed = match final_byte {
                b'J' => matches!(params, b"" | [b'0'..=b'3' | b'6'..=b'9'] | [b'1', b'0'..=b'5']),
                b'K' => matches!(params, b"" | [b'0'..=b'6']),
                b'L' => matches!(params, b"" | [b'0'..=b'8']),
                b'S' => matches!(params, b"" | b"0" | b"1"),
                b'e' => matches!(params, b"" | b"0" | b"2" | b"6"),
                b'B' => size(params),
                _ => false,
            };
            if allowed { Ok(rest) } else { Err(unsupported) }
        }
        _ => Err(unsupported),
    }
}

fn rendition(params: &[u8]) -> bool {
    if matches!(params, b"" | b"0") {
        return true;
    }
    // Default stands alone (Annex E, CP03 note 5). Only combine distinct
    // aspects; this profile does not assign an order to conflicting actions.
    let mut seen = 0u8;
    for field in params.split(|&b| b == b';') {
        let aspect = match field {
            b"1" | b"22" => 1,
            b"3" | b"23" => 2,
            b"4" | b"24" => 4,
            b"9" | b"29" => 8,
            b"26" => 16,
            _ => return false,
        };
        if seen & aspect != 0 {
            return false;
        }
        seen |= aspect;
    }
    true
}

fn size(params: &[u8]) -> bool {
    // GSM takes line and character dimensions, in that order. Both default
    // to 100. Annex D permits empty/zero fields and omitted trailing defaults.
    let mut fields = params.split(|&b| b == b';');
    matches!(fields.next(), Some(b"" | b"0" | b"100"))
        && matches!(
            fields.next(),
            None | Some(b"" | b"0" | b"50" | b"100" | b"200")
        )
        && fields.next().is_none()
}
