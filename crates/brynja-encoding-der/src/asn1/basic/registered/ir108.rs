//! ISO-IR 108; ANSI X3.110-1983 §§4.3–4.4, 5.1–5.4, 6.1–6.2. Syntax only.

use super::BasicError;

#[cfg(test)]
mod geometry_tests;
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
        // §6.1.2 effectors, §6.1.6 BEL/CAN/SDC, and Figure 65 text/blink.
        [
            0x07..=0x0d | 0x18 | 0x1a | 0x1e | 0x88..=0x8f | 0x95..=0x9e,
            tail @ ..,
        ] => Some(tail),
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

pub(super) enum Entry {
    Default,
    NeedsReset,
}

// Figure 14 and Tables 4–5: retain the two-dimensional format byte.
// Single-value width starts at 1, multi-value width at 3. Pixel size and
// drawing position are presentation state, not needed to delimit operands.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Domain(u8);

impl Domain {
    const INITIAL: Self = Self(0xc8);

    fn coordinate_width(self) -> usize {
        usize::from(((self.0 >> 2) & 7).saturating_add(1))
    }
}

// In the default GR, opcodes and numeric data belong to the same PDI set.
// Consume the contiguous numeric run once. Its terminator is the next item.
fn pdi_item<'a>(body: &'a [u8], domain: &mut Domain) -> Result<Option<&'a [u8]>, BasicError> {
    let [
        opcode @ (0xa0..=0xa1 | 0xa4..=0xab | 0xb0..=0xb3 | 0xb8 | 0xbd),
        operands @ ..,
    ] = body
    else {
        return Ok(None);
    };
    let end = operands
        .iter()
        .position(|&b| b < 0xc0)
        .unwrap_or(operands.len());
    let (data, tail) = operands.split_at(end);
    let width = domain.coordinate_width();
    match (opcode, data) {
        // Figure 29: absent operands have zero defaults; a third is reserved.
        (0xa0, [] | [_] | [_, _]) => {
            if data.first().is_some_and(|first| first & 1 != 0) {
                *domain = Domain::INITIAL;
            }
        }
        // The new width applies to DOMAIN's own optional logical-pel operand.
        // §5.3.2.2.5 pads a short operand for display; preserve its wire length.
        (0xa1, [format @ 0xc0..=0xdf, pel @ ..])
            if pel.len() <= Domain(*format).coordinate_width() =>
        {
            *domain = Domain(*format);
        }
        // POINT, LINE, RECTANGLE without a separate start point. Each
        // coordinate is one operand; the last can be sent short.
        (0xa4..=0xa9 | 0xb0..=0xb1, [_, ..]) => (),
        // SET and LINE/RECTANGLE: each pair supplies a start and an end
        // or dimensions. A partial final operand is not an absent one.
        (0xaa..=0xab | 0xb2..=0xb3, [_, ..]) if data.chunks(width).len().is_multiple_of(2) => {}
        // FIELD: no operand selects the unit screen; one gives dimensions;
        // two give origin and dimensions. Additional bytes are reserved.
        (0xb8, _) if data.chunks(width).len() <= 2 => (),
        // Figure 28: DC is fixed and at least one six-bit interval follows.
        (0xbd, [0xdc, _, ..]) => (),
        _ => return Err(BasicError::UnsupportedRepertoire),
    }
    Ok(Some(tail))
}

/// Consume one segment. Return is recognized only between complete items:
/// never inside a graphic or a format effector's operands.
pub(super) fn segment(bytes: &[u8], entry: Entry) -> Result<(Entry, &[u8]), BasicError> {
    let mut body = bytes
        .strip_prefix(b"A")
        .ok_or(BasicError::UnsupportedRepertoire)?;
    let mut previous = Previous::Start;
    // On re-entry do not guess whether the alternative system retained a
    // previous lock or operand format. NSR makes both interpretations agree.
    if matches!(entry, Entry::NeedsReset) && !body.starts_with(&[0x1f]) {
        return Err(BasicError::UnsupportedRepertoire);
    }
    // None in GL is primary G0; None in GR is the G1 PDI set.
    let mut left: Option<Chart> = None;
    let mut right: Option<Chart> = None;
    let mut domain = Domain::INITIAL;
    loop {
        if let [0x1f, rest @ ..] = body {
            // §6.1.6.5: an immediately following control terminates NSR;
            // leave it for ordinary dispatch. Support explicit low-half
            // coordinates, without treating them as repeatable graphics.
            body = match rest {
                [0x40..=0x7f, 0x40..=0x7f, tail @ ..] => tail,
                [0x00..=0x1f | 0x80..=0x9f, ..] => rest,
                _ => return Err(BasicError::UnsupportedRepertoire),
            };
            left = None;
            right = None;
            domain = Domain::INITIAL;
            previous = Previous::Control;
            continue;
        }
        // Unlike NSR, selective RESET does not restore graphic invocation.
        if right.is_none()
            && let Some(tail) = pdi_item(body, &mut domain)?
        {
            body = tail;
            previous = Previous::Control;
            continue;
        }
        if let Some(tail) = after_control(body, previous) {
            previous = Previous::Control;
            body = tail;
            continue;
        }
        // All graphic arms finish on a spacing character, including a base
        // consumed together with its nonspacing mark. Control operands do not.
        body = match body {
            [0x1b, b'%', b'@', tail @ ..] if previous != Previous::Start => {
                let entry = if left.is_none() && right.is_none() && domain == Domain::INITIAL {
                    Entry::Default
                } else {
                    Entry::NeedsReset
                };
                return Ok((entry, tail));
            }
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
