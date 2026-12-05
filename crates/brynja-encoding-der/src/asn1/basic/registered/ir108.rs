//! ISO-IR 108; ANSI X3.110-1983 §§4.3–4.4, 5.1–5.2, 5.4, 6.1.2, 6.2.7–8. Syntax only.

use super::BasicError;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Chart {
    Supplementary,
    Mosaic,
}

// SI must make its next primary character available. Position 2/0 already
// denotes SPACE in a 94-cell set, but denotes a mosaic under LS3 (§4.4).
fn restore_primary(left: &mut Option<Chart>, byte: u8) -> Result<(), BasicError> {
    if left.is_some()
        && ((0x21..=0x7e).contains(&byte) || (byte == b' ' && *left == Some(Chart::Mosaic)))
    {
        *left = None;
        Ok(())
    } else {
        Err(BasicError::UnsupportedRepertoire)
    }
}

impl Chart {
    fn consume<'a>(
        self,
        cell: u8,
        rest: &'a [u8],
        left: &mut Option<Chart>,
    ) -> Result<&'a [u8], BasicError> {
        match (self, cell) {
            (Self::Supplementary, 0x21..=0x3f | 0x50..=0x7e) => Ok(rest),
            // The nonspacing mark belongs to G2; its base is a *primary*
            // character in GL, even when the mark was received in GR (§5.2).
            (Self::Supplementary, 0x40..=0x4f) => {
                let (base, tail) = match (rest, *left) {
                    // SPACE in either 94-cell set produces the spacing form.
                    ([b' ', tail @ ..], None | Some(Self::Supplementary)) => return Ok(tail),
                    ([base, tail @ ..], None) => (*base, tail),
                    ([0x0f, base, tail @ ..], Some(_)) => {
                        restore_primary(left, *base)?;
                        (*base, tail)
                    }
                    _ => return Err(BasicError::UnsupportedRepertoire),
                };
                if base == b' ' || super::accented(cell, base) {
                    Ok(tail)
                } else {
                    Err(BasicError::UnsupportedRepertoire)
                }
            }
            (Self::Mosaic, 0x20..=0x3f | 0x5f..=0x7f) => Ok(rest),
            _ => Err(BasicError::UnsupportedRepertoire),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Previous {
    Start,
    Graphic,
    Control,
}

fn after_control(body: &[u8], previous: Previous) -> Option<&[u8]> {
    match body {
        // §6.1.2 format effectors and Figure 65 standalone text/blink controls.
        [0x08..=0x0d | 0x1e | 0x88..=0x8f | 0x95..=0x9e, tail @ ..] => Some(tail),
        // APS coordinates are numbers independent of either graphic chart.
        [
            0x1c,
            0x20..=0x7f | 0xa0..=0xff,
            0x20..=0x7f | 0xa0..=0xff,
            tail @ ..,
        ] => Some(tail),
        // Ignore bit 8 of the repeat count. Only consume it; never expand it.
        [0x86, 0x40..=0x7f | 0xc0..=0xff, tail @ ..] | [0x87, tail @ ..]
            if previous == Previous::Graphic =>
        {
            Some(tail)
        }
        _ => None,
    }
}

/// Consume one segment. Return is recognized only between complete items:
/// never inside a graphic or a format effector's operands.
pub(super) fn segment(bytes: &[u8]) -> Result<&[u8], BasicError> {
    let mut body = bytes
        .strip_prefix(b"A")
        .ok_or(BasicError::UnsupportedRepertoire)?;
    let mut previous = Previous::Start;
    // None in GL is primary G0; None in GR is the unimplemented G1 PDI set.
    let mut left: Option<Chart> = None;
    let mut right: Option<Chart> = None;
    loop {
        if let Some(tail) = after_control(body, previous) {
            previous = Previous::Control;
            body = tail;
            continue;
        }
        // All graphic arms finish on a spacing character, including a base
        // consumed together with its nonspacing mark. Control operands do not.
        body = match body {
            [0x1b, b'%', b'@', tail @ ..] if previous != Previous::Start => return Ok(tail),
            [b' ', tail @ ..] if previous != Previous::Start && left != Some(Chart::Mosaic) => tail,
            [cell @ 0x20..=0x7f, tail @ ..] => match left {
                Some(chart) => chart.consume(*cell, tail, &mut left)?,
                None if (0x21..=0x7e).contains(cell) => tail,
                None => return Err(BasicError::UnsupportedRepertoire),
            },
            // §4.3.3: bit 8 does not select GR for the single-shift operand.
            // C0/C1 positions still have no cell in either graphic chart.
            [0x19, cell, tail @ ..] => {
                Chart::Supplementary.consume(cell & 0x7f, tail, &mut left)?
            }
            [0x1d, cell, tail @ ..] => Chart::Mosaic.consume(cell & 0x7f, tail, &mut left)?,
            // LS2/LS3 lock into GL; SI restores the primary repertoire.
            [
                0x1b,
                selector @ (b'n' | b'o'),
                cell @ 0x20..=0x7f,
                tail @ ..,
            ] => {
                let chart = if *selector == b'n' {
                    Chart::Supplementary
                } else {
                    Chart::Mosaic
                };
                if left == Some(chart) {
                    return Err(BasicError::UnsupportedRepertoire);
                }
                left = Some(chart);
                chart.consume(*cell, tail, &mut left)?
            }
            [0x0f, cell, tail @ ..] => {
                restore_primary(&mut left, *cell)?;
                tail
            }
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
                chart.consume(cell & 0x7f, tail, &mut left)?
            }
            [cell @ 0xa0..=0xff, tail @ ..] => right
                .ok_or(BasicError::UnsupportedRepertoire)?
                .consume(cell & 0x7f, tail, &mut left)?,
            _ => return Err(BasicError::UnsupportedRepertoire),
        };
        previous = Previous::Graphic;
    }
}
