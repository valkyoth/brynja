//! ISO-IR 108; ANSI X3.110-1983 §§4.3–4.4, 5.1–5.2, 5.4. No presentation commands.

use super::BasicError;

#[cfg(test)]
mod tests;

/// Consume complete graphics in the default register configuration. The return
/// switch is recognized only between graphics, never inside a shifted operand.
pub(super) fn graphics(bytes: &[u8]) -> Result<&[u8], BasicError> {
    let mut body = bytes
        .strip_prefix(b"A")
        .ok_or(BasicError::UnsupportedRepertoire)?;
    let mut started = false;
    loop {
        body = match body {
            [0x1b, b'%', b'@', tail @ ..] if started => return Ok(tail),
            [0x21..=0x7e, tail @ ..] => tail,
            [b' ', tail @ ..] if started => tail,
            // SS2 selects exactly one G2 cell. A nonspacing mark then needs
            // its primary base; SPACE produces the spacing form (Tables 26–27).
            [0x19, 0x21..=0x3f | 0x50..=0x7e, tail @ ..] => tail,
            [0x19, mark @ 0x40..=0x4f, base, tail @ ..]
                if *base == b' ' || super::accented(*mark, *base) =>
            {
                tail
            }
            // SS3 selects exactly one G3 mosaic. Fig. 63 assigns 65 cells,
            // including 5/15 as a second solid mosaic; reserved cells fail.
            [0x1d, 0x20..=0x3f | 0x5f..=0x7f, tail @ ..] => tail,
            _ => return Err(BasicError::UnsupportedRepertoire),
        };
        started = true;
    }
}
