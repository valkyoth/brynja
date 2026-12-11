//! X3.110 Table 1 designates a set in a slot; Table 2 invokes a slot in an area.

use super::{BasicError, Domain, Previous, pdi_item};
use BasicError::UnsupportedRepertoire as Invalid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Set {
    Primary,
    Supplementary,
    Picture,
    Mosaic,
    Drcs,
    Macro,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    G0,
    G1,
    G2,
    G3,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Registers {
    slots: [Set; 4],
    gl: Slot,
    gr: Slot,
}

impl Registers {
    pub(super) const INITIAL: Self = Self {
        slots: [Set::Primary, Set::Picture, Set::Supplementary, Set::Mosaic],
        gl: Slot::G0,
        gr: Slot::G1,
    };

    fn set(&self, slot: Slot) -> Set {
        let [a, b, c, d] = self.slots;
        match slot {
            Slot::G0 => a,
            Slot::G1 => b,
            Slot::G2 => c,
            Slot::G3 => d,
        }
    }
    pub(super) fn left(&self) -> Set {
        self.set(self.gl)
    }
    pub(super) fn right_picture(&self) -> bool {
        self.set(self.gr) == Set::Picture
    }

    fn designate(&mut self, intermediate: u8, final_byte: u8) -> Result<Slot, BasicError> {
        let [a, b, c, d] = &mut self.slots;
        let (slot, old) = match intermediate {
            b'(' => (Slot::G0, a),
            b')' | b'-' => (Slot::G1, b),
            b'*' | b'.' => (Slot::G2, c),
            b'+' | b'/' => (Slot::G3, d),
            _ => return Err(Invalid),
        };
        let new = match final_byte {
            b'B' if intermediate <= b'+' => Set::Primary,
            b'|' if intermediate <= b'+' => Set::Supplementary,
            b'W' if slot != Slot::G0 => Set::Picture,
            b'}' if slot != Slot::G0 => Set::Mosaic,
            b'{' if slot != Slot::G0 => Set::Drcs,
            b'z' if slot != Slot::G0 => Set::Macro,
            _ => return Err(Invalid),
        };
        if *old == new {
            return Err(Invalid);
        }
        *old = new;
        Ok(slot)
    }

    fn accent<'a>(&mut self, mark: u8, rest: &'a [u8]) -> Result<&'a [u8], BasicError> {
        let (base, tail) = match rest {
            [b' ', tail @ ..] if matches!(self.left(), Set::Primary | Set::Supplementary) => {
                return Ok(tail);
            }
            [base @ 0x21..=0x7e, tail @ ..] if self.left() == Set::Primary => (*base, tail),
            [base @ 0xa1..=0xfe, tail @ ..] if self.set(self.gr) == Set::Primary => {
                (base & 0x7f, tail)
            }
            [0x0f, base @ 0x20..=0x7e, tail @ ..]
                if self.gl != Slot::G0
                    && self.set(Slot::G0) == Set::Primary
                    && (*base != b' '
                        || !matches!(self.left(), Set::Primary | Set::Supplementary)) =>
            {
                self.gl = Slot::G0;
                (*base, tail)
            }
            _ => return Err(Invalid),
        };
        if base == b' ' || super::super::accented(mark, base) {
            Ok(tail)
        } else {
            Err(Invalid)
        }
    }

    // The local profile requires a designation or lock to introduce an item
    // from that very slot. No pending state crosses a control or segment.
    pub(super) fn item<'a>(
        &mut self,
        body: &'a [u8],
        domain: &mut Domain,
        previous: Previous,
        stored_macro: bool,
    ) -> Result<(Previous, &'a [u8]), BasicError> {
        let (required, body) = match body {
            [0x1b, i @ (b'('..=b'+' | b'-'..=b'/'), f, tail @ ..] => {
                (Some(self.designate(*i, *f)?), tail)
            }
            _ => (None, body),
        };
        let old_left = self.left();
        let lock = match body {
            [0x0e, tail @ ..] => Some((true, Slot::G1, tail)),
            [0x0f, tail @ ..] => Some((true, Slot::G0, tail)),
            [0x1b, b'n', tail @ ..] => Some((true, Slot::G2, tail)),
            [0x1b, b'o', tail @ ..] => Some((true, Slot::G3, tail)),
            [0x1b, b'k' | b'~', tail @ ..] => Some((false, Slot::G1, tail)),
            [0x1b, b'l' | b'}', tail @ ..] => Some((false, Slot::G2, tail)),
            [0x1b, b'm' | b'|', tail @ ..] => Some((false, Slot::G3, tail)),
            _ => None,
        };
        let (slot, bytes, single) = if let Some((low, slot, bytes)) = lock {
            let active = if low { &mut self.gl } else { &mut self.gr };
            if *active == slot
                || !matches!(bytes.first(), Some(0x20..=0x7f | 0xa0..=0xff))
                || bytes.first().is_some_and(|b| (*b < 0x80) != low)
            {
                return Err(Invalid);
            }
            *active = slot;
            (slot, bytes, false)
        } else {
            match body {
                [0x19, tail @ ..] => (Slot::G2, tail, true),
                [0x1d, tail @ ..] => (Slot::G3, tail, true),
                [0x20..=0x7f, ..] => (self.gl, body, false),
                [0xa0..=0xff, ..] => (self.gr, body, false),
                _ => return Err(Invalid),
            }
        };
        if required.is_some_and(|r| r != slot) {
            return Err(Invalid);
        }
        let [byte @ (0x20..=0x7f | 0xa0..=0xff), tail @ ..] = bytes else {
            return Err(Invalid);
        };
        let cell = byte & 0x7f;
        let rest = match self.set(slot) {
            // §§5.5, 6.2.2: DEF/DEFT store a reference without invoking it.
            // Its expansion is not known to be a spacing graphic for REPEAT.
            // Outside stored bodies we cannot predict a live call's effects.
            Set::Macro if stored_macro => return Ok((Previous::Control, tail)),
            Set::Picture => {
                // §4.3.2: a single-shifted picture opcode has no associated
                // operand; the next byte belongs to the ordinary active set.
                let rest = if single {
                    pdi_item(core::slice::from_ref(byte), domain, true, true)?.ok_or(Invalid)?;
                    tail
                } else {
                    pdi_item(
                        bytes,
                        domain,
                        self.left() == Set::Picture,
                        self.right_picture(),
                    )?
                    .ok_or(Invalid)?
                };
                return Ok((Previous::Control, rest));
            }
            Set::Primary | Set::Supplementary
                if *byte == b' '
                    && !single
                    && ((lock.is_none() && required.is_none() && previous != Previous::Start)
                        || (lock.is_some()
                            && self.left() == Set::Primary
                            && !matches!(old_left, Set::Primary | Set::Supplementary))) =>
            {
                tail
            }
            Set::Primary if (0x21..=0x7e).contains(&cell) => tail,
            Set::Supplementary if matches!(cell,0x21..=0x3f | 0x50..=0x7e) => tail,
            Set::Supplementary if (0x40..=0x4f).contains(&cell) => self.accent(cell, tail)?,
            Set::Mosaic if matches!(cell,0x20..=0x3f | 0x5f..=0x7f) => tail,
            Set::Drcs => tail, // all 96 slots are spacing, including undefined slots (§5.6)
            _ => return Err(Invalid),
        };
        Ok((Previous::Graphic, rest))
    }
}
