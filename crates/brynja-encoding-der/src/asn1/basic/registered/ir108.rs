//! ISO-IR 108; ANSI X3.110-1983 §§4.3–4.4, 5.1–5.4, 6.1–6.2. Syntax only.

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
#[cfg(test)]
mod wire_tests;

use super::{Adjacent, RegisteredError, c1};

mod macros;
mod registers;
mod reset;
mod wire;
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
            Self::Graphic => Adjacent::IR_136_SPACING,
            Self::Registered(adjacent) => adjacent,
            Self::Start
            | Self::Control
            | Self::Reference(_)
            | Self::Picture
            | Self::ClearMacros => Adjacent::OTHER,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Controls {
    Ir136,
    Naplps,
}

impl Controls {
    fn c1(self, body: &[u8]) -> Option<(u8, &[u8])> {
        match (self, body) {
            (_, [code @ 0x80..=0x9f, tail @ ..]) => Some((*code, tail)),
            // X3.110 §4.3.3 permits ESC Fe inside the alternative system.
            (Self::Naplps, [0x1b, ..]) => {
                let (fe @ 0x40..=0x5f, tail) = self.esc(body)? else {
                    return None;
                };
                Some((0x80 | (fe & 0x1f), tail))
            }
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
    fn boundary<'a>(&mut self, code: u8, data: &'a [u8]) -> Result<&'a [u8], RegisteredError> {
        let (next, tail) = match (code, Controls::Naplps.skip(data)) {
            // §6.2.3: consecutive DEFD advances the slot without a name.
            (0x83, tail) if *self == Self::Glyph => (Self::Glyph, tail),
            (0x83, [name, tail @ ..]) if name & 0x7f >= 0x20 => (Self::Glyph, tail),
            (0x84, [name, tail @ ..]) if (0x41..=0x44).contains(&(name & 0x7f)) => {
                (Self::Texture, tail)
            }
            (0x85, tail) if *self != Self::Segment => (Self::Segment, tail),
            _ => return Err(RegisteredError::UnsupportedRepertoire),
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
    match (code, controls.skip(data)) {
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
        // APS has two mandatory address fields.
        [0x1c, rest @ ..] => controls.address(rest, false).ok(),
        _ => None,
    }
}

// Figure 14 and Tables 4–5: retain the full format byte.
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

// Registered IR 135 has no NAPLPS transport interleaving.
pub(super) fn after_reset_address(rest: &[u8]) -> Result<&[u8], RegisteredError> {
    Controls::Ir136.address(rest, true)
}

pub(super) struct Session<'a> {
    profile: super::VideotexStringProfile<'a>,
    state: macros::State,
    names: macros::Names<'a>,
    entered: bool,
}

impl<'a> Session<'a> {
    pub(super) fn new(profile: super::VideotexStringProfile<'a>) -> Self {
        Self {
            profile,
            state: macros::State::new(profile.presentation),
            names: macros::Names::new(profile.budget),
            entered: false,
        }
    }

    pub(super) fn finish(&self) -> Result<(), RegisteredError> {
        self.names.finish()
    }

    // ECMA-35 §15.4.2 restores the outer ISO 2022 state. The protocol
    // must supply the lifetime of the separate NAPLPS presentation state.
    fn start(&mut self, body: &[u8]) -> Result<(), RegisteredError> {
        use super::VideotexReentry;
        if self.entered {
            match self.profile.reentry {
                VideotexReentry::Retain => return Ok(()),
                VideotexReentry::RequireReset
                    if self.state != macros::State::new(self.profile.presentation)
                        && !body.starts_with(&[0x1f]) =>
                {
                    return Err(RegisteredError::UnsupportedRepertoire);
                }
                _ => (),
            }
            self.names.clear()?;
            self.state = macros::State::new(self.profile.presentation);
        }
        self.entered = true;
        self.names
            .load(self.profile.definitions, self.profile.presentation)
    }

    /// Return is recognized only between complete items, not inside
    /// a graphic or a format effector's operands.
    pub(super) fn segment(&mut self, bytes: &'a [u8]) -> Result<&'a [u8], RegisteredError> {
        let mut body = bytes
            .strip_prefix(b"A")
            .ok_or(RegisteredError::UnsupportedRepertoire)?;
        self.start(Controls::Naplps.skip(body))?;
        let mut previous = Previous::Start;
        let mut mode = Body::Segment;
        loop {
            body = Controls::Naplps.skip(body);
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
                    return Err(RegisteredError::UnsupportedRepertoire);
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
