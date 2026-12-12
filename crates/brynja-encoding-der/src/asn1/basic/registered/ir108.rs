//! ISO-IR 108; ANSI X3.110-1983 §§4.3–4.4, 5.1–5.4, 6.1–6.2. Syntax only.

use super::{Adjacent, BasicError, BasicType, Pending, c0, c1};

#[cfg(test)]
mod colour_tests;
#[cfg(test)]
mod control_tests;
#[cfg(test)]
mod designation_tests;
#[cfg(test)]
mod geometry_tests;
#[cfg(test)]
mod invocation_tests;
#[cfg(test)]
mod tests;

mod registers;
pub(super) use registers::Registers;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Previous {
    Start,
    Graphic,
    Registered(Adjacent), // Not a repeatable T.101 repertoire byte.
    Control,
}

impl Previous {
    fn adjacent(self) -> Adjacent {
        match self {
            Self::Graphic => Adjacent::Ir136Spacing,
            Self::Registered(adjacent) => adjacent,
            Self::Start | Self::Control => Adjacent::Other,
        }
    }
}

#[derive(Clone, Copy)]
enum Controls {
    Ir136,
    Naplps,
}

impl Controls {
    fn c1(self, body: &[u8]) -> Option<(u8, &[u8])> {
        match (self, body) {
            (_, [code @ 0x80..=0x9f, tail @ ..]) => Some((*code, tail)),
            // X3.110 §4.3.3 permits ESC Fe inside the alternative system.
            (Self::Naplps, [0x1b, fe @ 0x40..=0x5f, tail @ ..]) => Some((0x80 | (fe & 0x1f), tail)),
            _ => None,
        }
    }

    // Definition names and REP counts: IR 136 sheets 4.104–106 specify
    // octets; X3.110 §§6.2.2–4, 6.2.7 specifies the low seven bits.
    fn operand(self, byte: u8) -> u8 {
        match self {
            Self::Ir136 => byte,
            Self::Naplps => byte & 0x7f,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Body<C> {
    Segment,
    Stored(Registers, Domain, C),
    PresentedMacro,
    Glyph,
    Texture,
}

impl<C: Copy + Eq> Body<C> {
    fn boundary<'a>(
        &mut self,
        controls: Controls,
        code: u8,
        data: &'a [u8],
        registers: &mut Registers,
        domain: &mut Domain,
        context: &mut C,
    ) -> Result<&'a [u8], BasicError> {
        // §6.2.2: DEF and DEFT store but do not present their contents.
        // Discard the body's private decoding state before the next definition
        // takes its snapshot. DEFP, glyphs and textures retain live changes.
        if let Self::Stored(saved, format, entry) = *self {
            *registers = saved;
            *domain = format;
            *context = entry;
        }
        let valid_name = |byte: u8| (0x20..=0x7f).contains(&controls.operand(byte));
        let (next, tail) = match (code, data) {
            (0x80 | 0x82, [name, tail @ ..]) if valid_name(*name) => {
                (Self::Stored(*registers, *domain, *context), tail)
            }
            (0x81, [name, tail @ ..]) if valid_name(*name) => (Self::PresentedMacro, tail),
            // §6.2.3: consecutive DEFD advances the slot without a name.
            (0x83, tail) if *self == Self::Glyph => (Self::Glyph, tail),
            (0x83, [name, tail @ ..]) if valid_name(*name) => (Self::Glyph, tail),
            (0x84, [name, tail @ ..]) if (0x41..=0x44).contains(&controls.operand(*name)) => {
                (Self::Texture, tail)
            }
            (0x85, tail) if *self != Self::Segment => (Self::Segment, tail),
            _ => return Err(BasicError::UnsupportedRepertoire),
        };
        *self = next;
        Ok(tail)
    }
}

fn after_control(controls: Controls, body: &[u8], previous: Previous) -> Option<&[u8]> {
    if let Some((code, data)) = controls.c1(body) {
        return match (code, data) {
            (0x86, [count, tail @ ..])
                if previous == Previous::Graphic
                    && (0x40..=0x7f).contains(&controls.operand(*count)) =>
            {
                Some(tail)
            }
            (0x87, tail) if previous == Previous::Graphic => Some(tail),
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

// IR 135 sheet 4.101 / T.101 §D.6.1.6.5. Two graphic bytes delimit the
// address even when they do not position the cursor. A control interrupts
// either slot and remains input for the *post-reset* decoder.
fn after_reset_address(rest: &[u8]) -> Result<&[u8], BasicError> {
    match rest {
        [
            0x20..=0x7f | 0xa0..=0xff,
            0x20..=0x7f | 0xa0..=0xff,
            tail @ ..,
        ] => Ok(tail),
        [0x00..=0x1f | 0x80..=0x9f, ..] => Ok(rest),
        [0x20..=0x7f | 0xa0..=0xff, control @ ..]
            if matches!(control.first(), Some(0x00..=0x1f | 0x80..=0x9f)) =>
        {
            Ok(control)
        }
        _ => Err(BasicError::UnsupportedRepertoire),
    }
}

// An IR 135 control in GeneralString did not enter the alternative coding
// system. Do not recognize its return delimiter, alternate locks or escapes.
// Consume the entire suffix: the outer decoder's registers are now stale.
pub(super) fn ir135_suffix(rest: &[u8]) -> Result<&[u8], BasicError> {
    let mut body = after_reset_address(rest)?;
    let mut registers = Registers::INITIAL;
    let mut domain = Domain::INITIAL;
    let mut previous = Previous::Control;
    let mut mode = Body::Segment;
    let mut c1 = c1::Set::Ir136;
    let mut primary = c0::Set::Ir135;
    let mut stored_end = None;
    let mut area = c1::Area::Outside;
    while let [byte, tail @ ..] = body {
        // A stored (not presented) macro does not execute its designations.
        // Require collection under the entry C1 and validation under the
        // body's selected C1 to agree on the first possible delimiter.
        if stored_end
            .is_some_and(|end| body.len() < end || (body.len() == end && c1 != c1::Set::Ir136))
        {
            return Err(BasicError::UnsupportedRepertoire);
        }
        let graphics = c1::GraphicContext::AfterReset(registers);
        if area.delimiter(
            (c1, primary),
            *byte,
            tail,
            Pending::None,
            graphics,
            previous.adjacent(),
        )? {
            previous = Previous::Control;
            body = tail;
            continue;
        }
        if let [0x1b, b'!', rest @ ..] = body {
            (primary, body) = primary.replace_for_replay(rest)?;
            // Designation itself doesn't consume the operand of BS or RPT.
            continue;
        }
        if let [0x1b, intermediate, rest @ ..] = body
            && let Some((new, tail)) = c1::Set::designation(*intermediate, rest)?
        {
            (c1, body) = c1.replace(new, tail, BasicType::GeneralString, Pending::None)?;
            if !body.first().is_some_and(|&b| c1.filing_operand(b)) {
                previous = Previous::Control;
            }
            continue;
        }
        let next = match byte {
            0x80..=0x85 if c1 == c1::Set::Ir136 => {
                // Every recognized boundary has C1=IR 136 and no open
                // area; only the primary control set needs an extra snapshot.
                let rest = mode.boundary(
                    Controls::Ir136,
                    *byte,
                    tail,
                    &mut registers,
                    &mut domain,
                    &mut primary,
                )?;
                stored_end = if matches!(mode, Body::Stored(..)) {
                    // Scan once per stored body; a valid boundary starts the
                    // next scan after its name, never inside this payload.
                    let n = rest
                        .iter()
                        .position(|b| (0x80..=0x85).contains(b))
                        .ok_or(BasicError::UnsupportedRepertoire)?;
                    Some(rest.split_at(n).1.len())
                } else {
                    None
                };
                rest
            }
            // The post-reset registers aren't the ordinary G0/G1 pair:
            // never guess a graphic operand for a foreign C1 command.
            0x95 if c1 == c1::Set::Ir133 => {
                let mut local = graphics;
                let rest = super::definition::read(*byte, tail, &mut local, &mut primary)?;
                if let c1::GraphicContext::AfterReset(next) = local {
                    registers = next;
                }
                rest
            }
            0x80..=0x9f if c1 != c1::Set::Ir136 => {
                c1.consume(*byte, tail, Pending::None, graphics, previous.adjacent())?
            }
            0x1f if primary == c0::Set::Ir135 => {
                registers = Registers::INITIAL;
                domain = Domain::INITIAL;
                c1 = c1::Set::Ir136;
                after_reset_address(tail)?
            }
            // T.101 §D.4.4: DELETE only when a 94-cell set is in GL.
            0x7f if registers.left().has_space_delete() => tail,
            _ if matches!(byte, 0x1b | 0x20..=0x7f | 0xa0..=0xff)
                || (primary.locking_shifts() && matches!(byte, 0x0e | 0x0f))
                || primary.single_shift(*byte).is_some() =>
            {
                (previous, body) =
                    registers.registered_item(body, Some(&mut domain), previous, primary)?;
                // A picture opcode can look like graphic data but is not
                // a character inside a filing/selection span or after CUS.
                if !matches!(area, c1::Area::Outside) && !previous.adjacent().is_graphic() {
                    return Err(BasicError::UnsupportedRepertoire);
                }
                continue;
            }
            0x80..=0x9f => after_control(Controls::Ir136, body, previous)
                .ok_or(BasicError::UnsupportedRepertoire)?,
            _ => {
                let rest = primary.consume(*byte, tail, Pending::None, previous.adjacent())?;
                if primary.is_backspace(*byte) {
                    let (adjacent, rest) = previous.adjacent().backspace(rest)?;
                    previous = Previous::Registered(adjacent);
                    body = rest;
                    continue;
                }
                rest
            }
        };
        previous = Previous::Control;
        body = next;
    }
    if mode == Body::Segment && area.may_finish(previous.adjacent()) {
        Ok(body)
    } else {
        Err(BasicError::UnsupportedRepertoire)
    }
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
    let mut registers = Registers::INITIAL;
    let mut domain = Domain::INITIAL;
    let mut mode = Body::Segment;
    loop {
        if let [0x1f, rest @ ..] = body {
            body = after_reset_address(rest)?;
            registers = Registers::INITIAL;
            domain = Domain::INITIAL;
            previous = Previous::Control;
            continue;
        }
        if let Some((code @ 0x80..=0x85, data)) = Controls::Naplps.c1(body) {
            // This alternative coding system has a fixed control grammar.
            body = mode.boundary(
                Controls::Naplps,
                code,
                data,
                &mut registers,
                &mut domain,
                &mut (),
            )?;
            previous = Previous::Control;
            continue;
        }
        if let Some(tail) = after_control(Controls::Naplps, body, previous) {
            previous = Previous::Control;
            body = tail;
            continue;
        }
        if let [0x1b, b'%', b'@', tail @ ..] = body {
            if previous == Previous::Start || mode != Body::Segment {
                return Err(BasicError::UnsupportedRepertoire);
            }
            let entry = if registers == Registers::INITIAL && domain == Domain::INITIAL {
                Entry::Default
            } else {
                Entry::NeedsReset
            };
            return Ok((entry, tail));
        }
        (previous, body) = registers.item(
            body,
            &mut domain,
            previous,
            matches!(mode, Body::Stored(..)),
        )?;
    }
}
