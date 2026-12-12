//! X3.110 §§5.5, 6.2.2. Check local references against the invocation
//! registers, without building an expanded string or following nested calls.
use super::{
    BasicError, Controls, Domain, Previous, Registers, after_control, after_reset_address,
};
use BasicError::UnsupportedRepertoire as Invalid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct State {
    pub(super) registers: Registers,
    pub(super) domain: Domain,
}

impl State {
    pub(super) const INITIAL: Self = Self {
        registers: Registers::INITIAL,
        domain: Domain::INITIAL,
    };

    pub(super) fn step<'a>(
        &mut self,
        body: &'a [u8],
        previous: Previous,
    ) -> Result<(Previous, &'a [u8]), BasicError> {
        if let [0x1f, rest @ ..] = body {
            *self = Self::INITIAL;
            return Ok((Previous::Control, after_reset_address(rest)?));
        }
        if let Some(tail) = after_control(Controls::Naplps, body, previous) {
            return Ok((Previous::Control, tail));
        }
        self.registers.item(body, &mut self.domain, previous)
    }

    // At definition time a delimiter can interrupt an NSR. At call time
    // never take an operand from outside the referenced slice.
    fn check(&mut self, mut bytes: &[u8], usage: Usage) -> Result<Effects, BasicError> {
        let mut previous = Previous::Control;
        let mut clear = false;
        while !bytes.is_empty() {
            if !matches!(usage, Usage::Call)
                && matches!(bytes, [0x1f] | [0x1f, 0x20..=0x7f | 0xa0..=0xff])
            {
                *self = Self::INITIAL;
                previous = Previous::Control;
                break;
            }
            if matches!(usage, Usage::Call) && bytes.starts_with(&[0x18]) {
                // CAN changes which bytes would run (§6.1.6.3).
                return Err(Invalid);
            }
            (previous, bytes) = self.step(bytes, previous)?;
            match previous {
                Previous::Reference(_) if !matches!(usage, Usage::Stored) => return Err(Invalid),
                Previous::ClearMacros => clear = true,
                _ => (),
            }
        }
        Ok(Effects {
            clear,
            picture: matches!(previous, Previous::Picture | Previous::ClearMacros),
        })
    }
}

enum Usage {
    Stored,
    Presented,
    Call,
}

struct Effects {
    clear: bool,
    picture: bool,
}

// Neither the low/high spelling of a name nor the chosen slot is part of
// its identity. An empty slice means absent, deleted, or already checked.
pub(super) struct Names<'a> {
    bodies: [&'a [u8]; 96],
    pending: u128,
    transmit: u128,
    last: Option<(u8, State, State, bool)>,
}

impl<'a> Names<'a> {
    pub(super) fn new() -> Self {
        Self {
            bodies: [&[]; 96],
            pending: 0,
            transmit: 0,
            last: None,
        }
    }

    pub(super) fn finish(&self) -> Result<(), BasicError> {
        if self.pending == 0 {
            Ok(())
        } else {
            Err(Invalid)
        }
    }

    pub(super) fn clear(&mut self) -> Result<(), BasicError> {
        self.finish()?;
        self.bodies.fill(&[]);
        self.transmit = 0;
        self.last = None;
        Ok(())
    }

    pub(super) fn define(
        &mut self,
        opcode: u8,
        data: &'a [u8],
        state: &mut State,
    ) -> Result<&'a [u8], BasicError> {
        let (&raw, rest) = data.split_first().ok_or(Invalid)?;
        let index = (raw & 0x7f).checked_sub(0x20).ok_or(Invalid)?;
        let bit = 1u128 << index;
        if self.pending & bit != 0 {
            return Err(Invalid); // cannot overwrite an unchecked body
        }
        let (payload, tail) = collect(rest)?;
        self.last = None;
        self.transmit &= !bit;
        match opcode {
            0x80 => {
                // DEF stores without presenting. A body not valid here
                // needs an actual checked call before deletion or return.
                let mut private = *state;
                if private.check(payload, Usage::Stored).is_err() {
                    self.pending |= bit;
                }
            }
            0x81 => {
                if state.check(payload, Usage::Presented)?.clear {
                    self.clear()?;
                }
            }
            0x82 => {
                let mut private = *state;
                private.check(payload, Usage::Stored)?;
                self.transmit |= bit;
            }
            _ => return Err(Invalid),
        }
        *self.bodies.get_mut(usize::from(index)).ok_or(Invalid)? = payload;
        Ok(tail)
    }

    pub(super) fn check_call(
        &mut self,
        name: u8,
        state: &mut State,
        rest: &[u8],
    ) -> Result<(), BasicError> {
        let index = (name & 0x7f).checked_sub(0x20).ok_or(Invalid)?;
        let bit = 1u128 << index;
        let before = *state;
        let picture = if let Some((saved, input, output, picture)) = self.last
            && saved == name
            && input == before
        {
            *state = output;
            picture
        } else {
            let slot = self.bodies.get_mut(usize::from(index)).ok_or(Invalid)?;
            if slot.is_empty() {
                return Err(Invalid);
            }
            if self.transmit & bit != 0 {
                return Ok(()); // no presentation effect, no transmission
            }
            // Each disjoint definition can be scanned only once more. Even
            // very long sequences of calls cannot multiply the input work.
            let payload = core::mem::take(slot);
            let effects = state.check(payload, Usage::Call)?;
            self.pending &= !bit;
            if effects.clear {
                self.clear()?;
            } else {
                self.last = Some((name, before, *state, effects.picture));
            }
            effects.picture
        };
        // A numeric run must not continue from a called picture into
        // caller bytes. Require a clear boundary for this subset.
        if picture && !matches!(rest.first(), Some(0..=0x1f | 0x80..=0x9f)) {
            return Err(Invalid);
        }
        Ok(())
    }
}

// The first direct or escaped definition delimiter belongs to the wire,
// independently of the graphics active when the body is later checked.
fn collect(bytes: &[u8]) -> Result<(&[u8], &[u8]), BasicError> {
    for (pos, _) in bytes.iter().enumerate() {
        let (payload, rest) = bytes.split_at(pos);
        if rest.starts_with(b"\x1b%@") {
            return Err(Invalid); // standard return never doubles as END
        }
        if let Some((code @ 0x80..=0x85, after)) = Controls::Naplps.c1(rest) {
            return Ok((payload, if code == 0x85 { after } else { rest }));
        }
    }
    Err(Invalid)
}
