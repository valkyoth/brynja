//! Graphic decoding shared by active, single-shifted and post-reset registers.
use super::super::super::{Pending, accented};
use super::{
    Adjacent, Controls, G0, Invalid, Previous, RegisteredError, RegisteredKind, Registers, Set,
    Shift, Slot, c0, g0_designation, g1,
};

impl Registers {
    fn accent<'a>(
        &mut self,
        mark: u8,
        rest: &'a [u8],
        primary: c0::Set,
    ) -> Result<&'a [u8], RegisteredError> {
        let (base, tail) = match rest {
            [b' ', tail @ ..] if self.left().has_space_delete() => {
                return Ok(tail);
            }
            [base @ 0x21..=0x7e, tail @ ..] if self.left() == Set::Primary => (*base, tail),
            [base @ 0xa1..=0xfe, tail @ ..] if self.set(self.gr) == Set::Primary => {
                (base & 0x7f, tail)
            }
            [0x0f, base @ 0x20..=0x7e, tail @ ..]
                if primary.locking_shifts()
                    && self.gl != Slot::G0
                    && self.set(Slot::G0) == Set::Primary
                    && (*base != b' ' || !self.left().has_space_delete()) =>
            {
                self.gl = Slot::G0;
                (*base, tail)
            }
            _ => return Err(Invalid),
        };
        if base == b' ' || accented(mark, base) {
            Ok(tail)
        } else {
            Err(Invalid)
        }
    }

    // X3.110 §§7.2–3. The primary byte can follow invocation of any
    // slot containing the primary chart, not just SI into the initial G0.
    fn primary_letter<'a>(
        &mut self,
        mut mark: u8,
        mut rest: &'a [u8],
        primary: c0::Set,
    ) -> Result<&'a [u8], RegisteredError> {
        let c = Controls::Naplps;
        loop {
            rest = c.skip(rest);
            if let Some(tail) = self.format(rest)? {
                rest = tail;
                continue;
            }
            let old_left = self.left();
            let (required, body) = self.designation(rest)?;
            let (set, bytes, shift) = self.select(required, body, c, primary)?;
            let (&base, tail) = bytes.split_first().ok_or(Invalid)?;
            if base == b' '
                && set.has_space_delete()
                && required.is_none()
                && (shift == Shift::Direct
                    || (shift == Shift::Locked && !old_left.has_space_delete()))
            {
                return Ok(tail);
            }
            let cell = base & 0x7f;
            let overlay = self.presentation && matches!(mark, 0x40 | 0x49 | 0x4c);
            // §7.1, Table 27. Presentation overlays precede a complete
            // repertoire character, which can itself be accented. This
            // does not turn the whole overprint into a new character.
            match (set, cell) {
                (Set::Primary, 0x21..=0x7e) if overlay || accented(mark, cell) => return Ok(tail),
                (Set::Supplementary, 0x21..=0x3f | 0x50..=0x7e) if overlay => return Ok(tail),
                (Set::Supplementary, 0x40..=0x4f) if overlay => {
                    mark = cell;
                    rest = tail;
                }
                _ => return Err(Invalid),
            }
        }
    }

    pub(super) fn spacing<'a>(
        &mut self,
        set: Set,
        byte: u8,
        tail: &'a [u8],
        previous: Previous,
        primary: c0::Set,
        controls: Controls,
    ) -> Result<(Previous, &'a [u8]), RegisteredError> {
        let cell = byte & 0x7f;
        let rest = match set {
            Set::Primary if b"AEIOUY".contains(&cell) => {
                return Ok((Previous::Registered(Adjacent::IR_6_VOWEL), tail));
            }
            Set::Primary if (0x21..=0x7e).contains(&cell) => tail,
            Set::Supplementary if matches!(cell,0x21..=0x3f | 0x50..=0x7e) => tail,
            Set::Supplementary if (0x40..=0x4f).contains(&cell) => match controls {
                Controls::Naplps => self.primary_letter(cell, tail, primary)?,
                Controls::Ir136 => self.accent(cell, tail, primary)?,
            },
            Set::Mosaic if matches!(cell,0x20..=0x3f | 0x5f..=0x7f) => tail,
            Set::Drcs => tail, // all 96 slots are spacing, including undefined slots (§5.6)
            Set::RegisteredG0(chart) if (0x21..=0x7e).contains(&byte) => {
                let (pending, rest) = Pending::NONE.consume(chart, byte, tail)?;
                if pending != Pending::NONE {
                    return self.finish_registered(pending, rest, primary);
                }
                return Ok((
                    Previous::Registered(previous.adjacent().graphic(
                        chart,
                        byte,
                        Pending::NONE,
                    )?),
                    rest,
                ));
            }
            Set::RegisteredG1(chart) => {
                let pending = chart.following(cell | 0x80, previous.adjacent())?;
                if chart == g1::G1::IR_180 {
                    return Ok((Previous::Registered(chart.adjacency(cell | 0x80)), tail));
                }
                return self.finish_registered(pending, tail, primary);
            }
            _ => return Err(Invalid),
        };
        Ok((Previous::Graphic, rest))
    }

    // One direct cell in the live half. Reuse the ordinary chart and mark
    // rules; an addressed byte in a picture or a macro name is not a base.
    pub(super) fn registered_step<'a>(
        &self,
        prefix: Pending,
        bytes: &'a [u8],
    ) -> Result<(Pending, &'a [u8]), RegisteredError> {
        let (&byte, tail) = bytes.split_first().ok_or(Invalid)?;
        let set = match byte {
            0x20..=0x7f => self.left(),
            0xa0..=0xff => self.set(self.gr),
            _ => return Err(Invalid),
        };
        if byte == b' ' && set.has_space_delete() {
            return Ok((prefix.space()?, tail));
        }
        match set {
            Set::RegisteredG1(chart) if chart.accepts_prefix(prefix, byte | 0x80) => {
                Ok((chart.graphic(byte | 0x80)?, tail))
            }
            Set::RegisteredG0(chart) if (0x21..=0x7e).contains(&byte) => {
                prefix.consume(chart, byte, tail)
            }
            Set::Primary if (0x21..=0x7e).contains(&(byte & 0x7f)) => {
                prefix.consume(G0::IR_6, byte & 0x7f, tail)
            }
            _ => Err(Invalid),
        }
    }

    fn finish_registered<'a>(
        &mut self,
        mut pending: Pending,
        mut rest: &'a [u8],
        primary: c0::Set,
    ) -> Result<(Previous, &'a [u8]), RegisteredError> {
        while pending != Pending::NONE {
            // A G0 companion designation must introduce a real cell, never
            // SPACE or DELETE. Only SI may be needed to actually invoke G0.
            if let [0x1b, i @ (b'(' | b'$' | b'&'), data @ ..] = rest {
                let (chart, data) = g0_designation(RegisteredKind::GeneralString, *i, data)?;
                let set = Set::from_g0(chart);
                if self.slots.contains(&set) {
                    return Err(Invalid);
                }
                let [g0, ..] = &mut self.slots;
                *g0 = set;
                rest = if self.gl != Slot::G0 && primary.locking_shifts() {
                    self.gl = Slot::G0;
                    data.strip_prefix(&[0x0f]).ok_or(Invalid)?
                } else if self.gl == Slot::G0 {
                    data
                } else {
                    return Err(Invalid);
                };
                if !matches!(rest.first(), Some(0x21..=0x7e)) {
                    return Err(Invalid);
                }
            } else if matches!(rest, [0x0e, ..] | [0x1b, b'~', ..]) {
                // Both halves can invoke the same IR 142 chart. A lock
                // changes only the area, not the pending underline.
                let (set, data, _) = self.select(Some(Slot::G1), rest, Controls::Ir136, primary)?;
                if !matches!(set, Set::RegisteredG1(g1::G1::IR_142)) {
                    return Err(Invalid);
                }
                rest = data;
            } else if let [0x0f, data @ ..] = rest {
                if !primary.locking_shifts()
                    || self.gl == Slot::G0
                    || !matches!(data.first(), Some(0x20..=0x7e))
                    || (data.starts_with(b" ") && self.left().has_space_delete())
                {
                    return Err(Invalid);
                }
                self.gl = Slot::G0;
                rest = data;
            }
            (pending, rest) = self.registered_step(pending, rest)?;
        }
        Ok((Previous::Registered(Adjacent::GRAPHIC), rest))
    }
}
