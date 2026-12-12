//! ISO-IR 108; ANSI X3.110-1983 §§4.3–4.4, 5.1–5.4, 6.1–6.2. Syntax only.

use super::{Adjacent, BasicError, c1};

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
mod macro_sessions;
#[cfg(test)]
mod macro_tests;
#[cfg(test)]
mod tests;

mod macros;
mod registers;
mod reset;
pub(super) use registers::Registers;
pub(super) use reset::{Format, registered_control};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Previous {
    Start,
    Graphic,
    Registered(Adjacent), // Not a repeatable T.101 repertoire byte.
    Control,
    Reference(u8),
    Picture,
    ClearMacros,
}

impl Previous {
    fn adjacent(self) -> Adjacent {
        match self {
            Self::Graphic => Adjacent::Ir136Spacing,
            Self::Registered(adjacent) => adjacent,
            Self::Start
            | Self::Control
            | Self::Reference(_)
            | Self::Picture
            | Self::ClearMacros => Adjacent::Other,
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
enum Body {
    Segment,
    Glyph,
    Texture,
}

impl Body {
    fn boundary<'a>(&mut self, code: u8, data: &'a [u8]) -> Result<&'a [u8], BasicError> {
        let (next, tail) = match (code, data) {
            // §6.2.3: consecutive DEFD advances the slot without a name.
            (0x83, tail) if *self == Self::Glyph => (Self::Glyph, tail),
            (0x83, [name, tail @ ..]) if name & 0x7f >= 0x20 => (Self::Glyph, tail),
            (0x84, [name, tail @ ..]) if (0x41..=0x44).contains(&(name & 0x7f)) => {
                (Self::Texture, tail)
            }
            (0x85, tail) if *self != Self::Segment => (Self::Segment, tail),
            _ => return Err(BasicError::UnsupportedRepertoire),
        };
        *self = next;
        Ok(tail)
    }
}

fn after_supplementary(
    controls: Controls,
    code: u8,
    data: &[u8],
    previous: Adjacent,
) -> Option<&[u8]> {
    match (code, data) {
        (0x86, [count, tail @ ..])
            if previous.ir136_spacing() && (0x40..=0x7f).contains(&controls.operand(*count)) =>
        {
            Some(tail)
        }
        (0x87, tail) if previous.ir136_spacing() => Some(tail),
        // IR 136 sheet 4.107 and X3.110 §6.2.8.3 tell a receiver
        // to ignore EDC1–4. Reserved values nevertheless cannot be
        // sent under T.101 §D.8.2.1(2) or X3.110 §8.2.1(2).
        (0x88..=0x90 | 0x95..=0x9f, tail) => Some(tail),
        _ => None,
    }
}

fn after_control(controls: Controls, body: &[u8], previous: Previous) -> Option<&[u8]> {
    if let Some((code, data)) = controls.c1(body) {
        return after_supplementary(controls, code, data, previous.adjacent());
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
pub(super) fn after_reset_address(rest: &[u8]) -> Result<&[u8], BasicError> {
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

pub(super) struct Session<'a> {
    profile: super::super::VideotexStringProfile<'a>,
    state: macros::State,
    names: macros::Names<'a>,
    entered: bool,
}

impl<'a> Session<'a> {
    pub(super) fn new(profile: super::super::VideotexStringProfile<'a>) -> Self {
        Self {
            profile,
            state: macros::State::INITIAL,
            names: macros::Names::new(profile.budget),
            entered: false,
        }
    }

    pub(super) fn finish(&self) -> Result<(), BasicError> {
        self.names.finish()
    }

    // ECMA-35 §15.4.2 restores the outer ISO 2022 state. The protocol
    // must supply the lifetime of the separate NAPLPS presentation state.
    fn start(&mut self, body: &[u8]) -> Result<(), BasicError> {
        use super::super::VideotexReentry;
        if self.entered {
            match self.profile.reentry {
                VideotexReentry::Retain => return Ok(()),
                VideotexReentry::RequireReset
                    if self.state != macros::State::INITIAL && !body.starts_with(&[0x1f]) =>
                {
                    return Err(BasicError::UnsupportedRepertoire);
                }
                _ => (),
            }
            self.names.clear()?;
            self.state = macros::State::INITIAL;
        }
        self.entered = true;
        self.names.load(self.profile.definitions)
    }

    /// Return is recognized only between complete items, not inside
    /// a graphic or a format effector's operands.
    pub(super) fn segment(&mut self, bytes: &'a [u8]) -> Result<&'a [u8], BasicError> {
        let mut body = bytes
            .strip_prefix(b"A")
            .ok_or(BasicError::UnsupportedRepertoire)?;
        self.start(body)?;
        let mut previous = Previous::Start;
        let mut mode = Body::Segment;
        loop {
            if let Some((code @ 0x80..=0x85, data)) = Controls::Naplps.c1(body) {
                if code <= 0x82 {
                    body = self.names.define(code, data, &mut self.state)?;
                    mode = Body::Segment;
                } else {
                    body = mode.boundary(code, data)?;
                }
                previous = Previous::Control;
                continue;
            }
            if let [0x1b, b'%', b'@', tail @ ..] = body {
                if previous == Previous::Start || mode != Body::Segment {
                    return Err(BasicError::UnsupportedRepertoire);
                }
                return Ok(tail);
            }
            (previous, body) = self.state.step(body, previous)?;
            match previous {
                Previous::Reference(name) => {
                    self.names.check_call(name, &mut self.state, body)?;
                    previous = Previous::Control;
                }
                Previous::ClearMacros => self.names.clear()?,
                _ => (),
            }
        }
    }
}
