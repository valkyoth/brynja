//! X3.110 §§5.5, 6.1.6.3 and 6.2.2. Validate local and agreed
//! references iteratively; never emit substituted or transmitted bytes.
use super::{Controls, Domain, Previous, RegisteredError, Registers, after_control};
use RegisteredError::UnsupportedRepertoire as Invalid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct State {
    pub(super) registers: Registers,
    pub(super) domain: Domain,
}

impl State {
    const INITIAL: Self = Self::new(false);

    pub(super) const fn new(presentation: bool) -> Self {
        Self {
            registers: Registers::new(presentation),
            domain: Domain::INITIAL,
        }
    }

    fn reset(&mut self) {
        *self = Self::new(self.registers.presentation());
    }

    pub(super) fn step<'a>(
        &mut self,
        body: &'a [u8],
        previous: Previous,
    ) -> Result<(Previous, &'a [u8]), RegisteredError> {
        if let [0x1f, rest @ ..] = body {
            self.reset();
            return Ok((Previous::Control, Controls::Naplps.address(rest, true)?));
        }
        if let Some(tail) = after_control(Controls::Naplps, body, previous) {
            return Ok((Previous::Control, tail));
        }
        self.registers.item(body, &mut self.domain, previous)
    }

    // A definition delimiter may interrupt an NSR address. A reference
    // stored in a definition is data, not a call. A stored DEF which
    // depends on a different entry state must be checked when called.
    fn stored(mut self, mut bytes: &[u8]) -> Result<(), RegisteredError> {
        let mut previous = Previous::Control;
        loop {
            bytes = Controls::Naplps.skip(bytes);
            if bytes.is_empty() {
                break;
            }
            if interrupted_reset(bytes) {
                break;
            }
            (previous, bytes) = self.step(bytes, previous)?;
        }
        Ok(())
    }
}

fn interrupted_reset(bytes: &[u8]) -> bool {
    let [0x1f, rest @ ..] = bytes else {
        return false;
    };
    match Controls::Naplps.skip(rest) {
        [] => true,
        [0x20..=0x7f | 0xa0..=0xff, tail @ ..] => Controls::Naplps.skip(tail).is_empty(),
        _ => false,
    }
}

#[derive(Clone, Copy)]
struct Transition {
    before: State,
    after: State,
    picture: bool,
}

impl Transition {
    const EMPTY: Self = Self {
        before: State::INITIAL,
        after: State::INITIAL,
        picture: false,
    };
}

// Names are 7-bit cells, not 8-bit register positions. Decode the index
// once so all bit sets and checked table lookups use exactly the same key.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Name(u8);

impl Name {
    fn new(raw: u8) -> Result<Self, RegisteredError> {
        Ok(Self((raw & 0x7f).checked_sub(0x20).ok_or(Invalid)?))
    }

    fn bit(self) -> u128 {
        1u128 << self.0
    }

    fn slot(self) -> usize {
        usize::from(self.0)
    }
}

#[derive(Clone, Copy)]
struct Return<'a> {
    name: Name,
    resume: &'a [u8],
    needs_check: bool,
}

pub(super) struct Names<'a> {
    bodies: [&'a [u8]; 96],
    pending: u128,
    transmit: u128,
    memo: [Transition; 96],
    valid: u128,
    remaining: usize,
}

impl<'a> Names<'a> {
    pub(super) fn new(remaining: usize) -> Self {
        Self {
            bodies: [&[]; 96],
            pending: 0,
            transmit: 0,
            memo: [Transition::EMPTY; 96],
            valid: 0,
            remaining,
        }
    }

    pub(super) fn finish(&self) -> Result<(), RegisteredError> {
        if self.pending == 0 {
            Ok(())
        } else {
            Err(Invalid)
        }
    }

    pub(super) fn clear(&mut self) -> Result<(), RegisteredError> {
        self.finish()?;
        self.bodies.fill(&[]);
        self.transmit = 0;
        self.valid = 0;
        Ok(())
    }

    fn charge(&mut self, len: usize) -> Result<(), RegisteredError> {
        self.remaining = self
            .remaining
            .checked_sub(len)
            .ok_or(RegisteredError::MacroWorkLimit)?;
        Ok(())
    }

    pub(super) fn load(
        &mut self,
        mut declarations: &'a [u8],
        presentation: bool,
    ) -> Result<(), RegisteredError> {
        self.charge(declarations.len())?;
        let mut initial = State::new(presentation);
        loop {
            declarations = Controls::Naplps.skip(declarations);
            if declarations.is_empty() {
                break;
            }
            let Some((code @ (0x80 | 0x82), data)) = Controls::Naplps.c1(declarations) else {
                return Err(Invalid);
            };
            declarations = self.define(code, data, &mut initial)?;
        }
        Ok(())
    }

    pub(super) fn define(
        &mut self,
        opcode: u8,
        data: &'a [u8],
        state: &mut State,
    ) -> Result<&'a [u8], RegisteredError> {
        let (&raw, rest) = Controls::Naplps.skip(data).split_first().ok_or(Invalid)?;
        let name = Name::new(raw)?;
        let bit = name.bit();
        if self.pending & bit != 0 {
            return Err(Invalid);
        }
        let (payload, tail) = collect(rest)?;
        // A changed definition can affect any number of indirect callers.
        // During DEFP a reference to the name being installed is a no-op;
        // it must not resolve to an earlier definition or poison the cache.
        self.valid = 0;
        self.transmit &= !bit;
        match opcode {
            0x80 => {
                if state.stored(payload).is_err() {
                    self.pending |= bit;
                }
            }
            0x81 => {
                self.run(state, payload, None, Some(name))?;
                self.valid = 0;
            }
            0x82 => {
                state.stored(payload)?;
                self.transmit |= bit;
            }
            _ => return Err(Invalid),
        }
        // Protocol padding alone does not define a callable name. Keep
        // real definitions intact so replay charges every stored octet.
        *self.bodies.get_mut(name.slot()).ok_or(Invalid)? =
            if Controls::Naplps.skip(payload).is_empty() {
                &[]
            } else {
                payload
            };
        Ok(tail)
    }

    pub(super) fn check_call(
        &mut self,
        name: u8,
        state: &mut State,
        rest: &'a [u8],
    ) -> Result<(), RegisteredError> {
        self.run(state, rest, Some(Name::new(name)?), None)
    }

    // A PDI's numeric run ends only at a real boundary in the restored
    // context. A name cannot double as an operand of the preceding command.
    fn boundary(picture: bool, resume: &[u8], state: &State) -> Result<(), RegisteredError> {
        if picture && state.registers.numeric(Controls::Naplps.skip(resume)) {
            Err(Invalid)
        } else {
            Ok(())
        }
    }

    // One return address per distinct active name. A call may reuse a
    // completed transition only with the same input state and dictionary.
    // Charge before entering a body, including every cache miss on replay.
    fn run(
        &mut self,
        state: &mut State,
        mut bytes: &'a [u8],
        mut call: Option<Name>,
        installing: Option<Name>,
    ) -> Result<(), RegisteredError> {
        let mut frames = [None; 96];
        let mut depth = 0usize;
        let mut active = 0u128;
        let mut previous = Previous::Control;
        loop {
            if let Some(name) = call.take() {
                let bit = name.bit();
                previous = Previous::Control;
                if Some(name) != installing {
                    let payload = *self.bodies.get(name.slot()).ok_or(Invalid)?;
                    if active & bit != 0 || payload.is_empty() {
                        return Err(Invalid);
                    }
                    if self.transmit & bit == 0 {
                        let memo = self.memo.get(name.slot()).ok_or(Invalid)?;
                        if self.valid & bit != 0 && memo.before == *state {
                            *state = memo.after;
                            Self::boundary(memo.picture, bytes, state)?;
                            if memo.picture {
                                previous = Previous::Picture;
                            }
                        } else {
                            self.charge(payload.len())?;
                            self.valid &= !bit;
                            self.memo.get_mut(name.slot()).ok_or(Invalid)?.before = *state;
                            *frames.get_mut(depth).ok_or(Invalid)? = Some(Return {
                                name,
                                resume: bytes,
                                needs_check: self.pending & bit != 0,
                            });
                            self.pending &= !bit;
                            active |= bit;
                            depth = depth.checked_add(1).ok_or(Invalid)?;
                            bytes = payload;
                        }
                    }
                }
            }

            // The caller's wire suffix is not part of this evaluation.
            if depth == 0 && installing.is_none() {
                return Ok(());
            }
            bytes = Controls::Naplps.skip(bytes);
            if bytes.is_empty() {
                if depth == 0 {
                    return Ok(());
                }
                depth = depth.checked_sub(1).ok_or(Invalid)?;
                let frame = frames
                    .get_mut(depth)
                    .and_then(Option::take)
                    .ok_or(Invalid)?;
                let bit = frame.name.bit();
                active &= !bit;
                bytes = frame.resume;
                let picture = matches!(previous, Previous::Picture | Previous::ClearMacros);
                Self::boundary(picture, bytes, state)?;
                // RESET may have deleted every definition mid-call. Never
                // repopulate the cache with transitions that clear names.
                if !self
                    .bodies
                    .get(frame.name.slot())
                    .ok_or(Invalid)?
                    .is_empty()
                {
                    let memo = self.memo.get_mut(frame.name.slot()).ok_or(Invalid)?;
                    memo.after = *state;
                    memo.picture = picture;
                    self.valid |= bit;
                }
                previous = if picture {
                    Previous::Picture
                } else {
                    Previous::Control
                };
                continue;
            }

            if depth == 0 && interrupted_reset(bytes) {
                state.reset();
                return Ok(());
            }
            if depth != 0
                && let [0x18, tail @ ..] = bytes
            {
                // CAN ends *all* called bodies. Keep the effects up to CAN
                // but don't apply subsequent changes. A previously unresolved
                // definition still needs a syntax check for its skipped tail.
                bytes = tail;
                while depth != 0 {
                    depth = depth.checked_sub(1).ok_or(Invalid)?;
                    let frame = frames
                        .get_mut(depth)
                        .and_then(Option::take)
                        .ok_or(Invalid)?;
                    if frame.needs_check {
                        state.stored(bytes)?;
                    }
                    bytes = frame.resume;
                }
                active = 0;
                previous = Previous::Control;
                continue;
            }
            (previous, bytes) = state.step(bytes, previous)?;
            match previous {
                Previous::Reference(raw) => call = Some(Name::new(raw)?),
                Previous::ClearMacros => self.clear()?,
                _ => (),
            }
        }
    }
}

// The first direct or escaped definition delimiter belongs to the wire,
// independently of the graphics active when the body is later checked.
fn collect(bytes: &[u8]) -> Result<(&[u8], &[u8]), RegisteredError> {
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
