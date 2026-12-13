//! X3.110 Table 1 designates a set in a slot; Table 2 invokes a slot in an area.

use super::super::{Adjacent, G0, RegisteredKind, c0, g0_designation, g1};
use super::{Controls, Domain, Previous, RegisteredError, wire};
use RegisteredError::UnsupportedRepertoire as Invalid;

mod text;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shift {
    Direct,
    Single,
    Locked,
}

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
    fn from_g0(chart: G0) -> Self {
        match chart {
            G0::IR_6 => Self::Primary,
            G0::IR_128 => Self::Supplementary,
            _ => Self::RegisteredG0(chart),
        }
    }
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
    presentation: bool,
}

impl Registers {
    pub(in super::super) const INITIAL: Self = Self::new(false);

    pub(super) const fn new(presentation: bool) -> Self {
        Self {
            slots: [Set::Primary, Set::Picture, Set::Supplementary, Set::Mosaic],
            gl: Slot::G0,
            gr: Slot::G1,
            presentation,
        }
    }

    pub(super) fn presentation(&self) -> bool {
        self.presentation
    }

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

    pub(in super::super) fn invokes_registered_g0(self, chart: G0) -> bool {
        self.left() == Set::RegisteredG0(chart)
    }

    pub(in super::super) fn graphic_at_delete(self) -> bool {
        !self.left().has_space_delete()
    }

    // One immediately invoked graphic for an IR 133 operand. This is a
    // read-only probe: no shift, picture instruction or macro is executed.
    pub(in super::super) fn rpc_operand(self, bytes: &[u8]) -> Option<&[u8]> {
        let (&byte, tail) = bytes.split_first()?;
        let set = match byte {
            0x20..=0x7f => self.left(),
            0xa0..=0xff => self.set(self.gr),
            _ => return None,
        };
        if byte == b' ' && set.has_space_delete() {
            return None;
        }
        if matches!(set, Set::Picture | Set::Macro | Set::Drcs) {
            return None;
        }
        if matches!(set, Set::RegisteredG0(_) | Set::RegisteredG1(_)) {
            return super::c1::direct_character(bytes, |prefix, input| {
                let (&first, remaining) = input.split_first()?;
                let (pending, end) = self.registered_step(prefix, input).ok()?;
                let multibyte = first < 0x80
                    && matches!(self.left(), Set::RegisteredG0(chart) if chart.is_multibyte());
                (multibyte || end.len() == remaining.len()).then_some((pending, end))
            });
        }
        // A multibyte cell or a single supplementary accent and its base
        // can occupy two bytes. Never cross a control to find the base.
        let mut probe = self;
        let (_, end) = probe
            .spacing(
                set,
                byte,
                tail,
                Previous::Control,
                c0::Set::absent(),
                Controls::Ir136,
            )
            .ok()?;
        Some(end)
    }
    pub(super) fn numeric(&self, bytes: &[u8]) -> bool {
        match bytes {
            [0x40..=0x7f, ..] => self.left() == Set::Picture,
            [0xc0..=0xff, ..] => self.right_picture(),
            _ => false,
        }
    }

    pub(super) fn right_picture(&self) -> bool {
        self.set(self.gr) == Set::Picture
    }

    // Reuse the registered, not the alternative-system, shift grammar.
    // Picture data is not text. With no picture domain even a valid opcode
    // fails before any picture operand can be consumed.
    pub(in super::super) fn macro_graphic_change<'a>(
        &mut self,
        bytes: &'a [u8],
        primary: c0::Set,
        previous: Adjacent,
    ) -> Result<(Adjacent, &'a [u8]), RegisteredError> {
        let (previous, rest) =
            self.registered_item(bytes, None, Previous::Registered(previous), primary)?;
        let adjacent = previous.adjacent();
        adjacent
            .is_graphic()
            .then_some((adjacent, rest))
            .ok_or(Invalid)
    }

    // IR 40 and IR 77 use exactly one column 2–7 cell other
    // than SPACE and DELETE, regardless of the low control set.
    pub(in super::super) fn c1_shift<'a>(
        &mut self,
        code: u8,
        tail: &'a [u8],
        primary: c0::Set,
        previous: Adjacent,
    ) -> Result<(Adjacent, &'a [u8]), RegisteredError> {
        let slot = match code {
            0x8e => Slot::G2,
            0x8f => Slot::G3,
            _ => return Err(Invalid),
        };
        let [byte @ 0x21..=0x7e, rest @ ..] = tail else {
            return Err(Invalid);
        };
        let (effect, end) = self.spacing(
            self.set(slot),
            *byte,
            rest,
            Previous::Registered(previous),
            primary,
            Controls::Ir136,
        )?;
        Ok((effect.adjacent(), end))
    }

    fn designate(&mut self, intermediate: u8, final_byte: u8) -> Result<Slot, RegisteredError> {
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
        if *old == new && !self.presentation {
            return Err(Invalid);
        }
        *old = new;
        Ok(slot)
    }

    // The compact profile requires a designation or lock to introduce
    // an item from that very slot. No pending state crosses a segment.
    fn designation<'a>(
        &mut self,
        body: &'a [u8],
    ) -> Result<(Option<Slot>, &'a [u8]), RegisteredError> {
        let c = Controls::Naplps;
        if let Some((i @ (b'('..=b'+' | b'-'..=b'/'), data)) = c.esc(body) {
            let (&f, tail) = c.skip(data).split_first().ok_or(Invalid)?;
            return Ok((Some(self.designate(i, f)?), c.skip(tail)));
        }
        Ok((None, body))
    }

    // X3.110 §4.3.2 and Table 2: in the presentation grammar a
    // designation and a locking shift are persistent commands. SS2/3 are
    // still tied to one graphic, unless interrupted by a C0 command.
    fn format<'a>(&mut self, body: &'a [u8]) -> Result<Option<&'a [u8]>, RegisteredError> {
        if !self.presentation {
            return Ok(None);
        }
        let c = Controls::Naplps;
        let (required, rest) = self.designation(body)?;
        if required.is_some() {
            return Ok(Some(rest));
        }
        if let Some((low, slot, tail)) = Self::lock(body, c, c0::Set::ir135(None)) {
            if low {
                self.gl = slot;
            } else {
                self.gr = slot;
            }
            return Ok(Some(tail));
        }
        if let [0x19 | 0x1d, tail @ ..] = body {
            let next = c.skip(tail);
            if matches!(next.first(), Some(0..=0x1f)) && !next.starts_with(b"\x1b%@") {
                return Ok(Some(next));
            }
        }
        Ok(None)
    }

    pub(super) fn item<'a>(
        &mut self,
        body: &'a [u8],
        domain: &mut Domain,
        previous: Previous,
    ) -> Result<(Previous, &'a [u8]), RegisteredError> {
        if let Some(next) = self.format(body)? {
            return Ok((Previous::Control, next));
        }
        let (required, body) = self.designation(body)?;
        // IR 108 uses the same SI/SO, SS2/SS3 positions and shifted
        // graphic-byte ranges as registered T.101 syntax III.
        self.invoked_item(
            required,
            body,
            Some(domain),
            previous,
            Controls::Naplps,
            c0::Set::ir135(None),
        )
    }

    // Outside an IR 108 segment, use registered designations only. The
    // reset assigns G2 and G3 implicitly; they are not free slots (§11.4).
    pub(super) fn registered_item<'a>(
        &mut self,
        body: &'a [u8],
        domain: Option<&mut Domain>,
        previous: Previous,
        primary: c0::Set,
    ) -> Result<(Previous, &'a [u8]), RegisteredError> {
        let (slot, new, rest) = match body {
            [0x1b, i @ (b'(' | b'$' | b'&'), rest @ ..] => {
                let (chart, rest) = g0_designation(RegisteredKind::GeneralString, *i, rest)?;
                (Slot::G0, Set::from_g0(chart), rest)
            }
            [0x1b, b'-', f, rest @ ..] => {
                let new = match g1::chart(*f)? {
                    g1::G1::IR_129 => Set::Mosaic,
                    chart => Set::RegisteredG1(chart),
                };
                (Slot::G1, new, rest)
            }
            [0x1b, b'n' | b'o' | b'|' | b'}' | b'~', ..] => {
                return self.invoked_item(None, body, domain, previous, Controls::Ir136, primary);
            }
            [0x1b, ..] => return Err(Invalid),
            _ => return self.invoked_item(None, body, domain, previous, Controls::Ir136, primary),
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
        self.invoked_item(Some(slot), rest, domain, previous, Controls::Ir136, primary)
    }

    fn lock(body: &[u8], c: Controls, primary: c0::Set) -> Option<(bool, Slot, &[u8])> {
        let (low, slot, tail) = match body {
            [0x0e, tail @ ..] if primary.locking_shifts() => (true, Slot::G1, tail),
            [0x0f, tail @ ..] if primary.locking_shifts() => (true, Slot::G0, tail),
            _ => match c.esc(body)? {
                (b'n', tail) => (true, Slot::G2, tail),
                (b'o', tail) => (true, Slot::G3, tail),
                (b'k' | b'~', tail) => (false, Slot::G1, tail),
                (b'l' | b'}', tail) => (false, Slot::G2, tail),
                (b'm' | b'|', tail) => (false, Slot::G3, tail),
                _ => return None,
            },
        };
        Some((low, slot, c.skip(tail)))
    }

    fn select<'a>(
        &mut self,
        required: Option<Slot>,
        body: &'a [u8],
        controls: Controls,
        primary: c0::Set,
    ) -> Result<(Set, &'a [u8], Shift), RegisteredError> {
        let (slot, bytes, shift) =
            if let Some((low, slot, bytes)) = Self::lock(body, controls, primary) {
                let active = if low { &mut self.gl } else { &mut self.gr };
                if *active == slot || bytes.first().is_none_or(|b| (*b < 0x80) != low) {
                    return Err(Invalid);
                }
                *active = slot;
                (slot, bytes, Shift::Locked)
            } else {
                match body {
                    [0x20..=0x7f, ..] => (self.gl, body, Shift::Direct),
                    [0xa0..=0xff, ..] => (self.gr, body, Shift::Direct),
                    [code, tail @ ..] => {
                        let tail = controls.skip(tail);
                        let slot = match primary.single_shift(*code).ok_or(Invalid)? {
                            c0::SingleShift::G2 => Slot::G2,
                            c0::SingleShift::G3 => Slot::G3,
                        };
                        // T.61 Annex A limits IR 106 SS2/SS3 to cells 2/1–7/14,
                        // even if the current G3 chart assigns its edge cells.
                        if primary.is_ir106() && !matches!(tail.first(), Some(0x21..=0x7e)) {
                            return Err(Invalid);
                        }
                        if !primary.is_ir135() && !matches!(tail.first(), Some(0x20..=0x7f)) {
                            return Err(Invalid);
                        }
                        (slot, tail, Shift::Single)
                    }
                    _ => return Err(Invalid),
                }
            };
        if required.is_some_and(|r| r != slot) {
            return Err(Invalid);
        }
        Ok((self.set(slot), bytes, shift))
    }

    fn invoked_item<'a>(
        &mut self,
        required: Option<Slot>,
        body: &'a [u8],
        domain: Option<&mut Domain>,
        previous: Previous,
        controls: Controls,
        primary: c0::Set,
    ) -> Result<(Previous, &'a [u8]), RegisteredError> {
        let old_left = self.left();
        let (set, bytes, shift) = self.select(required, body, controls, primary)?;
        let [byte @ (0x20..=0x7f | 0xa0..=0xff), tail @ ..] = bytes else {
            return Err(Invalid);
        };
        match set {
            Set::Macro if controls == Controls::Naplps => {
                Ok((Previous::Reference(*byte & 0x7f), tail))
            }
            Set::Picture => {
                let domain = domain.ok_or(Invalid)?;
                // X3.110 §4.3.2: a single-shifted opcode has no associated
                // operand; the next byte belongs to the ordinary active set.
                if shift == Shift::Single {
                    wire::picture(controls, core::slice::from_ref(byte), domain, true, true)?;
                    return Ok((Previous::Control, tail));
                }
                wire::picture(
                    controls,
                    bytes,
                    domain,
                    self.left() == Set::Picture,
                    self.right_picture(),
                )
            }
            // §4.4: SPACE and DELETE are not cells of a 94-position set,
            // cannot be single-shifted, and cannot justify a designation.
            _ if matches!(*byte, b' ' | 0x7f)
                && set.has_space_delete()
                && ((shift == Shift::Direct && required.is_none())
                    || (shift == Shift::Locked
                        && (self.left() == Set::Primary
                            || (required.is_none()
                                && matches!(self.left(), Set::RegisteredG0(_))))
                        && !old_left.has_space_delete())) =>
            {
                let previous = if *byte == b' ' {
                    Adjacent::SPACE
                } else {
                    Adjacent::OTHER
                };
                Ok((Previous::Registered(previous), tail))
            }
            _ => self.spacing(set, *byte, tail, previous, primary, controls),
        }
    }
}
