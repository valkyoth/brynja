//! ISO-IR 108; ANSI X3.110-1983 §§4.3–4.4, 5.1–5.4, 6.1–6.2. Syntax only.

use super::BasicError;

#[cfg(test)]
mod colour_tests;
#[cfg(test)]
mod control_tests;
#[cfg(test)]
mod geometry_tests;
#[cfg(test)]
mod invocation_tests;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Chart {
    Supplementary,
    Mosaic,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Left {
    Primary,
    Picture,
    Graphic(Chart),
}

// SI must make its next primary character available. Position 2/0 already
// denotes SPACE in a 94-cell set, but a mosaic under LS3 or RESET under SO.
fn restore_primary(left: &mut Left, byte: u8) -> Result<(), BasicError> {
    if *left != Left::Primary
        && ((0x21..=0x7e).contains(&byte)
            || (byte == b' ' && *left != Left::Graphic(Chart::Supplementary)))
    {
        *left = Left::Primary;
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
        left: &mut Left,
    ) -> Result<&'a [u8], BasicError> {
        match (self, cell) {
            (Self::Supplementary, 0x21..=0x3f | 0x50..=0x7e) => Ok(rest),
            // The nonspacing mark belongs to G2; its base is a *primary*
            // character in GL, even when the mark was received in GR (§5.2).
            (Self::Supplementary, 0x40..=0x4f) => {
                let (base, tail) = match (rest, *left) {
                    // SPACE in either 94-cell set produces the spacing form.
                    ([b' ', tail @ ..], Left::Primary | Left::Graphic(Self::Supplementary)) => {
                        return Ok(tail);
                    }
                    ([base, tail @ ..], Left::Primary) => (*base, tail),
                    ([0x0f, base, tail @ ..], _) => {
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

// X3.110 §4.3.3: ESC Fe is an alternative spelling of a C1 code even
// in the eight-bit environment. Never consume a lock or ESC % @ here.
fn c1(body: &[u8]) -> Option<(u8, &[u8])> {
    match body {
        [code @ 0x80..=0x9f, tail @ ..] => Some((*code, tail)),
        [0x1b, fe @ 0x40..=0x5f, tail @ ..] => Some((0x80 | (fe & 0x1f), tail)),
        _ => None,
    }
}

fn definition<'a>(
    code: u8,
    data: &'a [u8],
    left: Left,
    gr_picture: bool,
    domain: &mut Domain,
) -> Option<&'a [u8]> {
    let [name, payload @ ..] = data else {
        return None;
    };
    match code {
        // §6.2.2: delete or define a macro using only primary text. DEFP
        // would also display the text; the codec neither displays nor stores.
        0x80..=0x82 if name & 0x7f >= 0x20 => {
            let n = payload.iter().position(|b| !(0x20..=0x7e).contains(b))?;
            if n != 0 && left != Left::Primary {
                return None;
            }
            let terminator = payload.get(n..)?;
            return match c1(terminator)? {
                (0x85, tail) => Some(tail),
                // A new definition ends this macro, but the new command
                // (including its name and eventual terminator) must still parse.
                (0x80..=0x84, _) => Some(terminator),
                _ => None,
            };
        }
        0x83 if name & 0x7f >= 0x20 => (),
        0x84 if (0x41..=0x44).contains(&(name & 0x7f)) => (),
        _ => return None,
    }
    // §§6.2.3–4: validate picture instructions without creating a glyph
    // or mask. Changes to the DOMAIN survive END. An immediately repeated
    // DEF DRCS advances the character slot rather than consuming a new name.
    let mut body = payload;
    loop {
        match c1(body) {
            Some((0x85, tail)) => return Some(tail),
            Some((0x83, next)) if code == 0x83 => body = next,
            Some((0x80..=0x84, _)) => return Some(body),
            Some(_) => return None,
            None => body = pdi_item(body, domain, left == Left::Picture, gr_picture).ok()??,
        }
    }
}

fn after_control<'a>(
    body: &'a [u8],
    previous: Previous,
    left: Left,
    gr_picture: bool,
    domain: &mut Domain,
) -> Option<&'a [u8]> {
    if let Some((code, data)) = c1(body) {
        return match (code, data) {
            (0x80..=0x84, _) => definition(code, data, left, gr_picture, domain),
            // §6.2.7: ignore bit 8 of the repeat count. Never expand it.
            (0x86, [0x40..=0x7f | 0xc0..=0xff, tail @ ..]) | (0x87, tail)
                if previous == Previous::Graphic =>
            {
                Some(tail)
            }
            // Text, blink and field protection; no device-specific EDCs.
            (0x88..=0x90 | 0x95..=0x9f, tail) => Some(tail),
            _ => None,
        };
    }
    match body {
        // §6.1.2 effectors and §6.1.6 BEL/CAN/SDC.
        [0x07..=0x0d | 0x18 | 0x1a | 0x1e, tail @ ..] => Some(tail),
        // APS coordinates are numbers independent of either graphic chart.
        [
            0x1c,
            0x20..=0x7f | 0xa0..=0xff,
            0x20..=0x7f | 0xa0..=0xff,
            tail @ ..,
        ] => Some(tail),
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

    fn address_width(self) -> usize {
        usize::from((self.0 & 3).saturating_add(1))
    }

    fn coordinate_width(self) -> usize {
        usize::from(((self.0 >> 2) & 7).saturating_add(1))
    }
}

// Tables 16–17: three two-bit instructions per numeric byte, MSB first.
// A 00 move introduces a modifier. In a filled incremental polygon the
// draw-flag toggle is a null modifier and the next pair is still a modifier.
fn incremental_moves(data: &[u8], width: usize, polygon: bool) -> bool {
    let Some(moves) = data.get(width..) else {
        return false;
    };
    let mut modifier = false;
    for octet in moves {
        for shift in [4, 2, 0] {
            let pair = (octet >> shift) & 3;
            modifier = pair == 0 && (!modifier || polygon);
        }
    }
    !moves.is_empty() && !modifier
}

// An operand byte belongs to the instruction only if its half invokes the
// picture set. With G1 in both halves, a run may use either (X3.110 §5.3).
fn pdi_item<'a>(
    body: &'a [u8],
    domain: &mut Domain,
    gl: bool,
    gr: bool,
) -> Result<Option<&'a [u8]>, BasicError> {
    let [opcode, operands @ ..] = body else {
        return Ok(None);
    };
    if !((gl && (0x20..=0x3f).contains(opcode)) || (gr && (0xa0..=0xbf).contains(opcode))) {
        return Ok(None);
    }
    let end = operands
        .iter()
        .position(|&b| !((gl && (0x40..=0x7f).contains(&b)) || (gr && b >= 0xc0)))
        .unwrap_or(operands.len());
    let (data, tail) = operands.split_at(end);
    let width = domain.coordinate_width();
    match (opcode | 0x80, data) {
        // Figure 29: absent operands have zero defaults; a third is reserved.
        (0xa0, [] | [_] | [_, _]) => {
            if data.first().is_some_and(|first| first & 1 != 0) {
                *domain = Domain::INITIAL;
            }
        }
        // The new width applies to DOMAIN's own optional logical-pel operand.
        // §5.3.2.2.5 pads a short operand for display; preserve its wire length.
        (0xa1, [format, pel @ ..])
            if format & 0x20 == 0 && pel.len() <= Domain(format | 0x80).coordinate_width() =>
        {
            *domain = Domain(format | 0x80);
        }
        // Figures 16 and 19: all six bits of each fixed octet are assigned.
        // A short TEXT fixed operand is completed by implicit low zero bits.
        // When dimensions are present, at most one multi-value operand fits.
        (0xa2, [_]) => (),
        (0xa2, [_, _, size @ ..]) | (0xa3, [_, size @ ..]) if size.len() <= width => (),
        // POINT, LINE, RECTANGLE without a separate start point. Each
        // coordinate is one operand; the last can be sent short.
        (0xa4..=0xa9 | 0xb0..=0xb1, [_, ..]) => (),
        // SET and LINE/RECTANGLE: each pair supplies a start and an end
        // or dimensions. A partial final operand is not an absent one.
        (0xaa..=0xab | 0xb2..=0xb3, [_, ..]) if data.chunks(width).len().is_multiple_of(2) => {}
        // ARC needs an intermediate point; the end may be omitted for a
        // circle, or followed by more points for a spline. SET supplies the
        // start explicitly. Unlike SET and LINE these are not repeated pairs.
        (0xac..=0xad, [_, ..]) => (),
        (0xae..=0xaf, _) if data.len() > width => (),
        // Structural polygon profile: the start and at least two subsequent
        // vertices, then implicit closure. No intersection or area calculation.
        (0xb4..=0xb5, _) if data.chunks(width).len() >= 2 => (),
        (0xb6..=0xb7, _) if data.chunks(width).len() >= 3 => (),
        // FIELD: no operand selects the unit screen; one gives dimensions;
        // two give origin and dimensions. Additional bytes are reserved.
        (0xb8, _) if data.chunks(width).len() <= 2 => (),
        // INCREMENTAL POINT has a packing count, not a coordinate. Require
        // enough six-bit numeric data for at least one colour specification.
        (0xb9, [count, colors @ ..])
            if (1..=48).contains(&(count & 63))
                && colors.len() >= usize::from(count & 63).div_ceil(6) => {}
        (0xba | 0xbb, _) if incremental_moves(data, width, opcode & 0x7f == 0x3b) => (),
        // SET COLOR: absent means transparent; a numeric run contains one
        // or more colours (implicit repetition, final colour may be short).
        (0xbc, _) => (),
        // Figure 28: DC is fixed and at least one six-bit interval follows.
        (0xbd, [0x5c | 0xdc, _, ..]) => (),
        // SELECT COLOR alone selects mode zero. Each address uses the
        // single-value width, not the coordinate width. Reject reserved data.
        (0xbe, _) if data.chunks(domain.address_width()).len() <= 2 => (),
        // BLINK alone cancels. Otherwise each process has an address and
        // ON/OFF intervals. Only the last process can omit its start delay.
        (0xbf, _) => {
            let required = domain.address_width().saturating_add(2);
            let mut records = data.chunks(required.saturating_add(1));
            if records
                .next_back()
                .is_some_and(|last| last.len() < required)
            {
                return Err(BasicError::UnsupportedRepertoire);
            }
        }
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
    // At entry G0 is in GL; None in GR means the G1 picture set.
    let mut left = Left::Primary;
    let mut right: Option<Chart> = None;
    let mut domain = Domain::INITIAL;
    loop {
        if let [0x1f, rest @ ..] = body {
            // §6.1.6.5: match coordinate pairs or ignored pairs in either
            // half. A control in either position must be dispatched afresh.
            body = match rest {
                [
                    0x40..=0x7f | 0xc0..=0xff,
                    0x40..=0x7f | 0xc0..=0xff,
                    tail @ ..,
                ]
                | [
                    0x20..=0x3f | 0xa0..=0xbf,
                    0x20..=0x3f | 0xa0..=0xbf,
                    tail @ ..,
                ] => tail,
                [0x00..=0x1f | 0x80..=0x9f, ..] => rest,
                [0x20..=0x7f | 0xa0..=0xff, control @ ..]
                    if matches!(control.first(), Some(0x00..=0x1f | 0x80..=0x9f)) =>
                {
                    control
                }
                _ => return Err(BasicError::UnsupportedRepertoire),
            };
            left = Left::Primary;
            right = None;
            domain = Domain::INITIAL;
            previous = Previous::Control;
            continue;
        }
        // SO invokes G1 in GL; the immediate use must actually be in GL.
        if let [0x0e, rest @ ..] = body {
            if left == Left::Picture || !matches!(rest.first(), Some(0x20..=0x3f)) {
                return Err(BasicError::UnsupportedRepertoire);
            }
            body = pdi_item(rest, &mut domain, true, right.is_none())?
                .ok_or(BasicError::UnsupportedRepertoire)?;
            left = Left::Picture;
            previous = Previous::Control;
            continue;
        }
        // LS1R restores G1 into GR without resetting DOMAIN or GL. Like the
        // other locks, require an actual change and immediate use of the set.
        if let [0x1b, b'~' | b'k', rest @ ..] = body {
            if right.is_none() || !matches!(rest.first(), Some(0xa0..=0xbf)) {
                return Err(BasicError::UnsupportedRepertoire);
            }
            body = pdi_item(rest, &mut domain, left == Left::Picture, true)?
                .ok_or(BasicError::UnsupportedRepertoire)?;
            right = None;
            previous = Previous::Control;
            continue;
        }
        if let Some(tail) = pdi_item(body, &mut domain, left == Left::Picture, right.is_none())? {
            body = tail;
            previous = Previous::Control;
            continue;
        }
        if let Some(tail) = after_control(body, previous, left, right.is_none(), &mut domain) {
            previous = Previous::Control;
            body = tail;
            continue;
        }
        // All graphic arms finish on a spacing character, including a base
        // consumed together with its nonspacing mark. Control operands do not.
        body = match body {
            [0x1b, b'%', b'@', tail @ ..] if previous != Previous::Start => {
                let entry = if left == Left::Primary && right.is_none() && domain == Domain::INITIAL
                {
                    Entry::Default
                } else {
                    Entry::NeedsReset
                };
                return Ok((entry, tail));
            }
            [b' ', tail @ ..]
                if previous != Previous::Start && left != Left::Graphic(Chart::Mosaic) =>
            {
                tail
            }
            [cell @ 0x20..=0x7f, tail @ ..] => match left {
                Left::Graphic(chart) => chart.consume(*cell, tail, &mut left)?,
                Left::Primary if (0x21..=0x7e).contains(cell) => tail,
                _ => return Err(BasicError::UnsupportedRepertoire),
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
                if left == Left::Graphic(chart) {
                    return Err(BasicError::UnsupportedRepertoire);
                }
                left = Left::Graphic(chart);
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
                selector @ (b'}' | b'l' | b'|' | b'm'),
                cell @ 0xa0..=0xff,
                tail @ ..,
            ] => {
                let chart = if matches!(selector, b'}' | b'l') {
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
