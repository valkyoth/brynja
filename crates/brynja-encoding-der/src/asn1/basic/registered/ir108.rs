//! ISO-IR 108; ANSI X3.110-1983 §§4.3–4.4, 5.1–5.2, 5.4. No presentation commands.

use super::BasicError;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Chart {
    Supplementary,
    Mosaic,
}

impl Chart {
    fn consume(self, cell: u8, rest: &[u8]) -> Result<&[u8], BasicError> {
        match (self, cell) {
            (Self::Supplementary, 0x21..=0x3f | 0x50..=0x7e) => Ok(rest),
            // The nonspacing mark belongs to G2; its base is a *primary*
            // character in GL, even when the mark was received in GR (§5.2).
            (Self::Supplementary, 0x40..=0x4f) => match rest {
                [base, tail @ ..] if *base == b' ' || super::accented(cell, *base) => Ok(tail),
                _ => Err(BasicError::UnsupportedRepertoire),
            },
            (Self::Mosaic, 0x20..=0x3f | 0x5f..=0x7f) => Ok(rest),
            _ => Err(BasicError::UnsupportedRepertoire),
        }
    }
}

/// Consume complete graphics in the default register configuration. The return
/// switch is recognized only between graphics, never inside a shifted operand.
pub(super) fn graphics(bytes: &[u8]) -> Result<&[u8], BasicError> {
    let mut body = bytes
        .strip_prefix(b"A")
        .ok_or(BasicError::UnsupportedRepertoire)?;
    let mut started = false;
    // The initial GR invokes G1 (PDI). Only G2/G3 graphics are validated.
    let mut right: Option<Chart> = None;
    loop {
        body = match body {
            [0x1b, b'%', b'@', tail @ ..] if started => return Ok(tail),
            [0x21..=0x7e, tail @ ..] => tail,
            [b' ', tail @ ..] if started => tail,
            [0x19, cell, tail @ ..] => Chart::Supplementary.consume(*cell, tail)?,
            [0x1d, cell, tail @ ..] => Chart::Mosaic.consume(*cell, tail)?,
            // Table 2: LS2R and LS3R leave GL untouched. Require the lock
            // to introduce an actual graphic, not a trailing or unused shift.
            [
                0x1b,
                selector @ (b'}' | b'|'),
                cell @ 0xa0..=0xff,
                tail @ ..,
            ] => {
                let chart = if *selector == b'}' {
                    Chart::Supplementary
                } else {
                    Chart::Mosaic
                };
                if right == Some(chart) {
                    return Err(BasicError::UnsupportedRepertoire);
                }
                right = Some(chart);
                chart.consume(cell & 0x7f, tail)?
            }
            [cell @ 0xa0..=0xff, tail @ ..] => right
                .ok_or(BasicError::UnsupportedRepertoire)?
                .consume(cell & 0x7f, tail)?,
            _ => return Err(BasicError::UnsupportedRepertoire),
        };
        started = true;
    }
}
