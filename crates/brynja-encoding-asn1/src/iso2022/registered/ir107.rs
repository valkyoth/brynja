//! Teletex presentation controls (T.61 §§3.3.3.4, 4.2.4.2 and Annexes D/E).
use super::RegisteredError;

/// Consume control sequence operands and return the unconsumed suffix.
pub fn sequence(bytes: &[u8]) -> Result<&[u8], RegisteredError> {
    let unsupported = RegisteredError::UnsupportedRepertoire;
    // T.61 Annex D §5.4.2 does not impose a count or execution
    // order on variable-length selector lists. The public input limit
    // bounds the scan; do not copy, sort, execute or deduplicate them.
    let end = bytes
        .iter()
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
    // CP03 Note 5: default stands alone. The presentation effects of
    // repeated or competing selections are not an encoding constraint.
    params.split(|&b| b == b';').all(|field| {
        matches!(
            field,
            b"1" | b"3" | b"4" | b"9" | b"22" | b"23" | b"24" | b"26" | b"29"
        )
    })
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
