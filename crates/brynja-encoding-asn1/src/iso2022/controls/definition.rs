//! T.101 control definitions in GeneralString, including the continuation
//! after an IR 135 reset. Only the defining C1 owns its boundaries.
use super::{
    Adjacent, GraphicItem, Graphics, Pending, RegisteredError, RegisteredKind, c0, c1, ir108, jis,
};
use RegisteredError::UnsupportedRepertoire;
use c1::{Area, GraphicContext};

struct Body<G> {
    graphics: GraphicContext<G>,
    format: ir108::Format,
    primary: c0::Set,
    japanese: jis::State,
    supplementary: c1::Set,
    previous: Adjacent,
    area: Area,
}

struct Stored<G> {
    graphics: GraphicContext<G>,
    primary: c0::Set,
    japanese: jis::State,
    format: ir108::Format,
    remaining_at_delimiter: usize,
}

struct Frame<G> {
    owner: c1::Set,
    glyph: bool,
    stored: Option<Stored<G>>,
}

impl<G: Graphics> Frame<G> {
    fn open<'a>(
        local: &Body<G>,
        command: u8,
        rest: &'a [u8],
    ) -> Result<(Self, &'a [u8]), RegisteredError> {
        let owner = local.supplementary;
        let (stored, bytes) = match (owner, command, rest) {
            (c1::Set::Ir133, 0x95, [selector @ 0x40..=0x42, 0x20..=0x7f, tail @ ..]) => {
                (*selector != 0x41, tail)
            }
            (c1::Set::Ir136, 0x80..=0x83, [0x20..=0x7f, tail @ ..])
            | (c1::Set::Ir136, 0x84, [0x41..=0x44, tail @ ..]) => {
                (matches!(command, 0x80 | 0x82), tail)
            }
            _ => return Err(UnsupportedRepertoire),
        };
        // Stored definitions don't execute switches on collection. Require
        // their first wire delimiter and the parsed boundary to coincide.
        // At most one scan per owner covers a given byte.
        let stored = if stored {
            let pos = if owner == c1::Set::Ir133 {
                bytes
                    .windows(2)
                    .position(|w| matches!(w, [0x95, 0x40..=0x42 | 0x4f]))
            } else {
                bytes.iter().position(|b| (0x80..=0x85).contains(b))
            }
            .ok_or(UnsupportedRepertoire)?;
            Some(Stored {
                graphics: local.graphics,
                primary: local.primary,
                japanese: local.japanese,
                format: local.format,
                remaining_at_delimiter: bytes.split_at(pos).1.len(),
            })
        } else {
            None
        };
        Ok((
            Self {
                owner,
                glyph: command == 0x83,
                stored,
            },
            bytes,
        ))
    }

    fn close(self, local: &mut Body<G>) {
        if let Some(saved) = self.stored {
            local.graphics = saved.graphics;
            local.primary = saved.primary;
            local.japanese = saved.japanese;
            local.format = saved.format;
        }
    }

    fn valid(&self, len: usize, active: Option<c1::Set>) -> bool {
        self.stored.as_ref().is_none_or(|s| {
            len > s.remaining_at_delimiter
                || (len == s.remaining_at_delimiter && active == Some(self.owner))
        })
    }
}

pub(super) fn read<'a, G: Graphics>(
    mut bytes: &'a [u8],
    supplementary: c1::Set,
    graphics: &mut GraphicContext<G>,
    primary: &mut c0::Set,
    japanese: &mut jis::State,
) -> Result<&'a [u8], RegisteredError> {
    let mut local = Body {
        graphics: *graphics,
        format: ir108::Format::INITIAL,
        primary: *primary,
        japanese: *japanese,
        supplementary,
        previous: Adjacent::OTHER,
        area: Area::OUTSIDE,
    };
    // A second introducer for the same C1 closes the first definition.
    // The only possible nesting is one body from each C1, never a stack
    // proportional to the input. Reject crossing boundaries in either order.
    let mut active: Option<Frame<G>> = None;
    let mut suspended: Option<Frame<G>> = None;
    while let Some((&code, tail)) = bytes.split_first() {
        let owner = local.supplementary;
        if active
            .as_ref()
            .is_some_and(|f| !f.valid(bytes.len(), Some(owner)))
            || suspended
                .as_ref()
                .is_some_and(|f| !f.valid(bytes.len(), None))
        {
            return Err(UnsupportedRepertoire);
        }
        if local.area.delimiter(
            (owner, local.primary),
            code,
            tail,
            Pending::NONE,
            local.graphics,
            local.previous,
        )? {
            local.previous = Adjacent::OTHER;
            bytes = tail;
            continue;
        }
        if code == 0x1f && local.primary.is_ir135() {
            local.graphics = GraphicContext::AfterReset(ir108::Registers::INITIAL);
            local.format = ir108::Format::INITIAL;
            local.supplementary = c1::Set::Ir136;
            local.previous = Adjacent::OTHER;
            bytes = ir108::after_reset_address(tail)?;
            continue;
        }
        let end = match (owner, code, tail) {
            (c1::Set::Ir133, 0x95, [0x4f, rest @ ..]) => Some(rest),
            (c1::Set::Ir136, 0x85, _) => Some(tail),
            _ => None,
        };
        if let Some(rest) = end {
            let frame = active
                .take()
                .filter(|f| f.owner == owner)
                .ok_or(UnsupportedRepertoire)?;
            frame.close(&mut local);
            local.previous = Adjacent::OTHER;
            active = suspended.take();
            if active.is_none() && matches!(local.graphics, GraphicContext::Ordinary(..)) {
                (*graphics, *primary) = (local.graphics, local.primary);
                *japanese = local.japanese;
                return Ok(rest);
            }
            bytes = rest;
            continue;
        }
        if owner.definition_start(code) {
            local.previous = Adjacent::OTHER;
            if let Some(frame) = active.take() {
                if owner == frame.owner {
                    if code == 0x83 && frame.glyph {
                        // Consecutive DEFD advances to the next slot without a name.
                        active = Some(frame);
                        bytes = tail;
                        continue;
                    }
                    frame.close(&mut local);
                } else if suspended.is_none() {
                    suspended = Some(frame);
                } else {
                    return Err(UnsupportedRepertoire);
                }
            }
            let (frame, remaining) = Frame::open(&local, code, tail)?;
            active = Some(frame);
            bytes = remaining;
            continue;
        }
        let photo = active.as_ref().is_some_and(|f| f.owner == c1::Set::Ir133);
        bytes = local.item(code, bytes, tail, photo)?;
    }
    if active.is_none() && local.area.may_finish(local.previous) {
        Ok(bytes)
    } else {
        Err(UnsupportedRepertoire)
    }
}

impl<G: Graphics> Body<G> {
    fn item<'a>(
        &mut self,
        code: u8,
        bytes: &'a [u8],
        tail: &'a [u8],
        photo: bool,
    ) -> Result<&'a [u8], RegisteredError> {
        if let [0x1b, b'!', rest @ ..] = bytes {
            // Validate immediate use in this loop, without handing an NSR
            // (and the rest of the caller's value) to the top-level decoder.
            let (next, operand) = if G::IMMEDIATE {
                self.primary.replace_for_replay(rest)?
            } else {
                self.primary.select(rest, RegisteredKind::GeneralString)?
            };
            self.primary = next;
            return Ok(operand);
        }
        if let [0x1b, intermediate, rest @ ..] = bytes
            && let Some((next, operand)) = c1::Set::designation(*intermediate, rest)?
        {
            let (next, operand) = if !G::IMMEDIATE {
                (
                    next.select(RegisteredKind::GeneralString, Pending::NONE)?,
                    operand,
                )
            } else {
                self.supplementary.replace(
                    next,
                    operand,
                    RegisteredKind::GeneralString,
                    Pending::NONE,
                )?
            };
            self.supplementary = next;
            if !operand.first().is_some_and(|b| next.filing_operand(*b)) {
                self.previous = Adjacent::OTHER;
            }
            return Ok(operand);
        }
        let previous = self.previous;
        self.previous = Adjacent::OTHER;
        if self.supplementary.c1_shift(code)
            && let GraphicContext::AfterReset(regs) = &mut self.graphics
        {
            let (adjacent, end) = regs.c1_shift(code, tail, self.primary, previous)?;
            self.previous = adjacent;
            return Ok(end);
        }
        if let GraphicContext::AfterReset(registers) = &mut self.graphics
            && (matches!(code, 0x1b | 0x20..=0x7f | 0xa0..=0xff)
                || (self.primary.locking_shifts() && matches!(code, 0x0e | 0x0f))
                || self.primary.single_shift(code).is_some())
        {
            let (effect, end) = self.format.item(
                registers,
                self.primary,
                previous,
                bytes,
                photo || self.area.active(),
            )?;
            self.previous = effect;
            return Ok(end);
        }
        if self.supplementary.c1_shift(code) && !G::IMMEDIATE {
            return self.changed(bytes, previous);
        }
        match code {
            0x80..=0x9f => self.supplementary.consume(
                code,
                tail,
                Pending::NONE,
                self.graphics,
                previous,
                self.primary,
            ),
            0x1b => self.changed(bytes, previous),
            b if (self.primary.locking_shifts() && matches!(b, 0x0e | 0x0f))
                || self.primary.super_shift(b)
                || self.primary.single_shift(b).is_some() =>
            {
                self.changed(bytes, previous)
            }
            0..=0x1f => {
                let rest = self.primary.consume(
                    code,
                    tail,
                    Pending::NONE,
                    previous,
                    self.graphics,
                    &mut self.japanese,
                )?;
                if self.primary.is_backspace(code) {
                    self.previous = c0::backspace(previous, self.primary, rest)?;
                }
                Ok(rest)
            }
            _ => self.changed(bytes, previous),
        }
    }

    fn changed<'a>(
        &mut self,
        bytes: &'a [u8],
        previous: Adjacent,
    ) -> Result<&'a [u8], RegisteredError> {
        let GraphicContext::Ordinary(state) = &mut self.graphics else {
            return Err(UnsupportedRepertoire);
        };
        let mut input = bytes;
        let mut pending = Pending::NONE;
        let mut last = previous;
        loop {
            let item = GraphicItem {
                kind: RegisteredKind::GeneralString,
                primary: self.primary,
                c1_shift: self
                    .supplementary
                    .c1_shift(input.first().copied().ok_or(UnsupportedRepertoire)?),
                pending,
                previous: last,
            };
            let before = input.len();
            (pending, last, input) = state.step(item, input)?;
            if input.len() >= before {
                return Err(UnsupportedRepertoire);
            }
            if pending == Pending::NONE {
                // In BER a designation or lock can stand on its own.
                if G::IMMEDIATE && !last.is_graphic() {
                    return Err(UnsupportedRepertoire);
                }
                self.previous = last;
                return Ok(input);
            }
        }
    }
}
