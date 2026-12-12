//! X3.110 Table 1 designates a set in a slot; Table 2 invokes a slot in an area.

use super::super::{Adjacent, BasicType, G0, Pending, c0, g0_designation, g1};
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
    RegisteredG0(G0),
    RegisteredG1(g1::G1),
}

impl Set {
    pub(super) fn has_space_delete(self) -> bool {
        matches!(
            self,
            Self::Primary | Self::Supplementary | Self::RegisteredG0(_)
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    G0,
    G1,
    G2,
    G3,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) struct Registers {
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

    pub(in super::super) fn graphic_at_delete(self) -> bool {
        !self.left().has_space_delete()
    }

    // One immediately invoked graphic for an IR 133 operand. This is a
    // read-only probe: no shift, picture instruction or macro is executed.
    pub(in super::super) fn character(self, bytes: &[u8], allow_space: bool) -> Option<&[u8]> {
        let (&byte, tail) = bytes.split_first()?;
        let set = match byte {
            0x20..=0x7f => self.left(),
            0xa0..=0xff => self.set(self.gr),
            _ => return None,
        };
        if byte == b' ' && set.has_space_delete() {
            return allow_space.then_some(tail);
        }
        if matches!(set, Set::Picture | Set::Macro | Set::Drcs) {
            return None;
        }
        // A multibyte cell or a single supplementary accent and its base
        // can occupy two bytes. Never cross a control to find the base.
        let mut probe = self;
        let (_, end) = probe
            .spacing(set, byte, tail, Previous::Control, c0::Set::Absent)
            .ok()?;
        (matches!(
            set,
            Set::RegisteredG0(G0::Multibyte(_)) | Set::Supplementary
        ) || end.len() == tail.len())
        .then_some(end)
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

    fn accent<'a>(
        &mut self,
        mark: u8,
        rest: &'a [u8],
        primary: c0::Set,
    ) -> Result<&'a [u8], BasicError> {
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
        // IR 108 uses the same SI/SO, SS2/SS3 positions and shifted
        // graphic-byte ranges as registered T.101 syntax III.
        self.invoked_item(
            required,
            body,
            domain,
            previous,
            stored_macro,
            c0::Set::Ir135,
        )
    }

    // Outside an IR 108 segment, use registered designations only. The
    // reset assigns G2 and G3 implicitly; they are not free slots (§11.4).
    pub(super) fn registered_item<'a>(
        &mut self,
        body: &'a [u8],
        domain: &mut Domain,
        previous: Previous,
        primary: c0::Set,
    ) -> Result<(Previous, &'a [u8]), BasicError> {
        let (slot, new, rest) = match body {
            [0x1b, i @ (b'(' | b'$' | b'&'), rest @ ..] => {
                let (chart, rest) = g0_designation(BasicType::GeneralString, *i, rest)?;
                let new = match chart {
                    G0::Ir6 => Set::Primary,
                    G0::Ir128 => Set::Supplementary,
                    _ => Set::RegisteredG0(chart),
                };
                (Slot::G0, new, rest)
            }
            [0x1b, b'-', f, rest @ ..] => {
                let new = match g1::chart(*f)? {
                    g1::G1::Ir129 => Set::Mosaic,
                    chart => Set::RegisteredG1(chart),
                };
                (Slot::G1, new, rest)
            }
            [0x1b, b'n' | b'o' | b'|' | b'}' | b'~', ..] => {
                return self.invoked_item(None, body, domain, previous, false, primary);
            }
            [0x1b, ..] => return Err(Invalid),
            _ => return self.invoked_item(None, body, domain, previous, false, primary),
        };
        if self.slots.contains(&new) {
            return Err(Invalid);
        }
        let [g0, g1, ..] = &mut self.slots;
        match slot {
            Slot::G0 => *g0 = new,
            Slot::G1 => *g1 = new,
            _ => return Err(Invalid),
        }
        // A designation followed by an ESC must not smuggle in an alternate
        // right-lock spelling. Only G1 can be newly invoked into GR here.
        if (matches!(rest, [0x1b, ..]) && !rest.starts_with(b"\x1b~"))
            || matches!((slot, rest), (Slot::G0, [0x0f, b' ', ..]))
        {
            return Err(Invalid);
        }
        self.invoked_item(Some(slot), rest, domain, previous, false, primary)
    }

    fn invoked_item<'a>(
        &mut self,
        required: Option<Slot>,
        body: &'a [u8],
        domain: &mut Domain,
        previous: Previous,
        stored_macro: bool,
        primary: c0::Set,
    ) -> Result<(Previous, &'a [u8]), BasicError> {
        let old_left = self.left();
        let lock = match body {
            [0x0e, tail @ ..] if primary.locking_shifts() => Some((true, Slot::G1, tail)),
            [0x0f, tail @ ..] if primary.locking_shifts() => Some((true, Slot::G0, tail)),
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
                [0x20..=0x7f, ..] => (self.gl, body, false),
                [0xa0..=0xff, ..] => (self.gr, body, false),
                [code, tail @ ..] => {
                    let slot = match primary.single_shift(*code).ok_or(Invalid)? {
                        c0::SingleShift::G2 => Slot::G2,
                        c0::SingleShift::G3 => Slot::G3,
                    };
                    if primary != c0::Set::Ir135 && !matches!(tail.first(), Some(0x20..=0x7f)) {
                        return Err(Invalid);
                    }
                    (slot, tail, true)
                }
                _ => return Err(Invalid),
            }
        };
        if required.is_some_and(|r| r != slot) {
            return Err(Invalid);
        }
        let [byte @ (0x20..=0x7f | 0xa0..=0xff), tail @ ..] = bytes else {
            return Err(Invalid);
        };
        match self.set(slot) {
            // §§5.5, 6.2.2: DEF/DEFT store a reference without invoking it.
            // Its expansion is not known to be a spacing graphic for REPEAT.
            // Outside stored bodies we cannot predict a live call's effects.
            Set::Macro if stored_macro => Ok((Previous::Control, tail)),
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
                Ok((Previous::Control, rest))
            }
            set if *byte == b' '
                && set.has_space_delete()
                && !single
                && ((lock.is_none() && required.is_none() && previous != Previous::Start)
                    || (lock.is_some()
                        && (self.left() == Set::Primary
                            || (required.is_none()
                                && matches!(self.left(), Set::RegisteredG0(_))))
                        && !old_left.has_space_delete())) =>
            {
                Ok((Previous::Graphic, tail))
            }
            set => self.spacing(set, *byte, tail, previous, primary),
        }
    }

    fn spacing<'a>(
        &mut self,
        set: Set,
        byte: u8,
        tail: &'a [u8],
        previous: Previous,
        primary: c0::Set,
    ) -> Result<(Previous, &'a [u8]), BasicError> {
        let cell = byte & 0x7f;
        let rest = match set {
            Set::Primary if (0x21..=0x7e).contains(&cell) => tail,
            Set::Supplementary if matches!(cell,0x21..=0x3f | 0x50..=0x7e) => tail,
            Set::Supplementary if (0x40..=0x4f).contains(&cell) => {
                self.accent(cell, tail, primary)?
            }
            Set::Mosaic if matches!(cell,0x20..=0x3f | 0x5f..=0x7f) => tail,
            Set::Drcs => tail, // all 96 slots are spacing, including undefined slots (§5.6)
            Set::RegisteredG0(chart) if (0x21..=0x7e).contains(&byte) => {
                let (pending, rest) = Pending::None.consume(chart, byte, tail)?;
                if pending != Pending::None {
                    return Err(Invalid);
                }
                return Ok((
                    Previous::Registered(previous.adjacent().graphic(chart, byte, true)?),
                    rest,
                ));
            }
            Set::RegisteredG1(chart) if chart.graphic(cell | 0x80)? == Pending::None => {
                return Ok((Previous::Registered(Adjacent::Graphic), tail));
            }
            _ => return Err(Invalid),
        };
        Ok((Previous::Graphic, rest))
    }
}
