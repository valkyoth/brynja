//! Text-mode T.101 definitions in GeneralString. A boundary belongs to its
//! defining C1, not to whichever foreign control set uses the same octet.
use super::{Adjacent, BasicError, BasicType, Pending, c0, c1, g1, ir108};
use BasicError::UnsupportedRepertoire;
use c1::{Area, GraphicContext};

struct Body {
    graphics: GraphicContext,
    primary: c0::Set,
    supplementary: c1::Set,
    previous: Adjacent,
    area: Area,
}

// Only the ordinary decoder can hand off to the picture decoder. Return the
// continuation rather than calling that decoder from a nested photo body.
pub(super) enum Exit<'a> {
    Closed(&'a [u8]),
    Reset(ResetBody, &'a [u8]),
    PresentedPhotoReset(ir108::Registers, &'a [u8]),
}

pub(super) enum ResetBody {
    Stored { remaining_at_delimiter: usize },
    Presented,
    Glyph,
    Texture,
}

pub(super) fn read<'a>(
    command: u8,
    rest: &'a [u8],
    graphics: &mut GraphicContext,
    primary: &mut c0::Set,
) -> Result<Exit<'a>, BasicError> {
    let (owner, stored, mut bytes) = match (command, rest) {
        (0x95, [selector @ 0x40..=0x42, 0x20..=0x7f, tail @ ..]) => {
            (c1::Set::Ir133, *selector != 0x41, tail)
        }
        (0x80..=0x83, [0x20..=0x7f, tail @ ..]) | (0x84, [0x41..=0x44, tail @ ..]) => {
            (c1::Set::Ir136, matches!(command, 0x80 | 0x82), tail)
        }
        _ => return Err(UnsupportedRepertoire),
    };
    // DEF/DEFT do not execute the switches during collection. Find the first
    // wire delimiter once and require parsing to stop at the very same byte.
    // This also catches a delimiter skipped inside a multi-byte operand.
    let raw_end = if stored {
        let pos = if owner == c1::Set::Ir133 {
            bytes
                .windows(2)
                .position(|w| matches!(w, [0x95, 0x40..=0x42 | 0x4f]))
        } else {
            bytes.iter().position(|b| (0x80..=0x85).contains(b))
        }
        .ok_or(UnsupportedRepertoire)?;
        Some(bytes.split_at(pos).1.len())
    } else {
        None
    };
    let mut local = Body {
        graphics: *graphics,
        primary: *primary,
        supplementary: owner,
        previous: Adjacent::Other,
        area: Area::OUTSIDE,
    };
    let mut photo_reset = false;
    let end = loop {
        let (&code, tail) = bytes.split_first().ok_or(UnsupportedRepertoire)?;
        if raw_end.is_some_and(|end| {
            bytes.len() < end || (bytes.len() == end && local.supplementary != owner)
        }) {
            return Err(UnsupportedRepertoire);
        }
        if local.area.delimiter(
            (local.supplementary, local.primary),
            code,
            tail,
            Pending::None,
            local.graphics,
            local.previous,
        )? {
            local.previous = Adjacent::Other;
            bytes = tail;
            continue;
        }
        if local.supplementary == owner {
            match (owner, code, tail) {
                (c1::Set::Ir133, 0x95, [0x4f, end @ ..]) => break end,
                (c1::Set::Ir133, 0x95, [0x40..=0x42, ..]) => break bytes,
                (c1::Set::Ir136, 0x85, _) => break tail,
                (c1::Set::Ir136, 0x83, _) if command == 0x83 => {
                    local.previous = Adjacent::Other;
                    bytes = tail;
                    continue;
                }
                (c1::Set::Ir136, 0x80..=0x84, _) => break bytes,
                _ => (),
            }
        }
        if code == 0x1f && local.primary.is_ir135() {
            if owner == c1::Set::Ir133 {
                // Still a photo text body: reset the charts but do not allow
                // pictures as characters or IR 136 END as its delimiter.
                local.graphics = GraphicContext::AfterReset(ir108::Registers::INITIAL);
                local.supplementary = c1::Set::Ir136;
                local.previous = Adjacent::Other;
                photo_reset = true;
                bytes = ir108::after_reset_address(tail)?;
                continue;
            }
            let scope = match (command, raw_end) {
                (0x80 | 0x82, Some(end)) => ResetBody::Stored {
                    remaining_at_delimiter: end,
                },
                (0x81, None) => ResetBody::Presented,
                (0x83, None) => ResetBody::Glyph,
                (0x84, None) => ResetBody::Texture,
                _ => return Err(UnsupportedRepertoire),
            };
            return Ok(Exit::Reset(scope, tail));
        }
        bytes = local.item(code, bytes, tail)?;
    };
    if !stored {
        (*graphics, *primary) = (local.graphics, local.primary);
        if photo_reset && let GraphicContext::AfterReset(registers) = local.graphics {
            return Ok(Exit::PresentedPhotoReset(registers, end));
        }
    }
    Ok(Exit::Closed(end))
}

impl Body {
    fn item<'a>(
        &mut self,
        code: u8,
        bytes: &'a [u8],
        tail: &'a [u8],
    ) -> Result<&'a [u8], BasicError> {
        if let [0x1b, b'!', rest @ ..] = bytes {
            // Validate immediate use in this loop, without handing an NSR
            // (and the rest of the caller's value) to the top-level decoder.
            let (next, operand) = self.primary.replace_for_replay(rest)?;
            self.primary = next;
            return Ok(operand);
        }
        if let [0x1b, intermediate, rest @ ..] = bytes
            && let Some((next, operand)) = c1::Set::designation(*intermediate, rest)?
        {
            let (next, operand) = self.supplementary.replace(
                next,
                operand,
                BasicType::GeneralString,
                Pending::None,
            )?;
            self.supplementary = next;
            if !operand.first().is_some_and(|b| next.filing_operand(*b)) {
                self.previous = Adjacent::Other;
            }
            return Ok(operand);
        }
        let previous = self.previous;
        self.previous = Adjacent::Other;
        if self.supplementary.c1_shift(code)
            && let GraphicContext::AfterReset(regs) = &mut self.graphics
        {
            let (adjacent, end) = regs.c1_shift(code, tail, self.primary, previous)?;
            self.previous = adjacent;
            return Ok(end);
        }
        match code {
            0x80..=0x9f => {
                // Consume only non-definition commands here. Do not recurse
                // into a foreign live definition or a called macro.
                self.supplementary.consume(
                    code,
                    tail,
                    Pending::None,
                    self.graphics,
                    previous,
                    self.primary,
                )
            }
            0x1b => self.changed(bytes, previous),
            b if (self.primary.locking_shifts() && matches!(b, 0x0e | 0x0f))
                || self.primary.super_shift(b)
                || self.primary.single_shift(b).is_some() =>
            {
                self.changed(bytes, previous)
            }
            0..=0x1f => {
                let rest = self.primary.consume(code, tail, Pending::None, previous)?;
                if self.primary.is_backspace(code) {
                    self.previous = previous.backspace(self.primary, rest)?;
                }
                Ok(rest)
            }
            _ => {
                if self.graphics.vn2_at(code) {
                    let chart = g1::G1::Ir180;
                    chart.following(code | 0x80, previous)?;
                    self.previous = chart.adjacency(code | 0x80);
                    return Ok(tail);
                }
                let rest = self
                    .graphics
                    .character(bytes, true)
                    .ok_or(BasicError::UnsupportedRepertoire)?;
                self.previous = match self.graphics {
                    _ if rest.len() != tail.len() => Adjacent::Graphic,
                    GraphicContext::Ordinary(_, g1::State::Left(set)) if code < 0x80 => {
                        set.adjacency(code | 0x80)
                    }
                    GraphicContext::Ordinary(_, g1::State::Right(set)) if code >= 0xa0 => {
                        set.adjacency(code)
                    }
                    GraphicContext::Ordinary(..) if code == b' ' => Adjacent::space(Pending::None),
                    GraphicContext::Ordinary(g0, _) => previous.graphic(g0, code, true)?,
                    GraphicContext::AfterReset(mut regs) => {
                        regs.macro_graphic_change(bytes, self.primary, previous)?.0
                    }
                };
                Ok(rest)
            }
        }
    }

    fn changed<'a>(&mut self, bytes: &'a [u8], previous: Adjacent) -> Result<&'a [u8], BasicError> {
        let (adjacent, rest) = self.graphics.change(bytes, self.primary, previous)?;
        self.previous = adjacent;
        Ok(rest)
    }
}
