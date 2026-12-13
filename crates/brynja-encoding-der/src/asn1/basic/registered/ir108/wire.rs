//! NAPLPS syntax is interleaved with protocol octets. Advance through the
//! original slice, never rewrite it or apply these rules to GeneralString.
use super::{Controls, Domain, Previous, RegisteredError};
use RegisteredError::UnsupportedRepertoire as Invalid;

impl Controls {
    // X3.110 §§6.1.4–6.1.6.1: transmission controls, DC1–4 and NUL
    // may occur *within* a presentation command. BEL and CAN may not.
    fn transparent(self, octet: u8) -> bool {
        matches!(self, Self::Naplps) && matches!(octet, 0x00..=0x06 | 0x10..=0x17)
    }

    pub(super) fn skip(self, mut bytes: &[u8]) -> &[u8] {
        while let [byte, tail @ ..] = bytes {
            if !self.transparent(*byte) {
                break;
            }
            bytes = tail;
        }
        bytes
    }

    pub(super) fn esc(self, bytes: &[u8]) -> Option<(u8, &[u8])> {
        let rest = bytes.strip_prefix(&[0x1b])?;
        let (&first, tail) = self.skip(rest).split_first()?;
        Some((first, tail))
    }

    // IR 135 sheet 4.101 / X3.110 §6.1.6.5. A control interrupting
    // either NSR address position is reprocessed in the new state. APS
    // requires two actual coordinates. Preserve trailing protocol octets.
    pub(super) fn address(self, mut rest: &[u8], reset: bool) -> Result<&[u8], RegisteredError> {
        for _ in 0..2 {
            rest = self.skip(rest);
            match rest {
                [0x20..=0x7f | 0xa0..=0xff, tail @ ..] => rest = tail,
                [_, ..] if reset => return Ok(rest),
                _ => return Err(Invalid),
            }
        }
        Ok(rest)
    }
}

// A run stops at the first nonnumeric item *in the invoked area*. Inspect
// at most two header bytes and use the exact logical length for all widths.
// Only incremental drawing needs a second pass over the numeric bytes.
struct Operands<'a> {
    raw: &'a [u8],
    controls: Controls,
    count: usize,
}

impl<'a> Operands<'a> {
    fn read(controls: Controls, mut rest: &'a [u8], gl: bool, gr: bool) -> (Self, &'a [u8]) {
        let start = rest;
        let mut count = 0usize;
        while let [byte, tail @ ..] = rest {
            if (gl && (0x40..=0x7f).contains(byte)) || (gr && *byte >= 0xc0) {
                count = count.saturating_add(1);
            } else if !controls.transparent(*byte) {
                break;
            }
            rest = tail;
        }
        let (raw, _) = start.split_at(start.len().saturating_sub(rest.len()));
        (
            Self {
                raw,
                controls,
                count,
            },
            rest,
        )
    }

    fn bytes(&self) -> impl Iterator<Item = u8> + '_ {
        self.raw
            .iter()
            .copied()
            .filter(|b| !self.controls.transparent(*b))
    }

    // X3.110 Tables 16–17. A 00 move introduces a modifier. In a filled
    // polygon another 00 leaves us expecting the modifier, not a new move.
    fn incremental_moves(&self, width: usize, polygon: bool) -> bool {
        let mut modifier = false;
        for octet in self.bytes().skip(width) {
            for shift in [4, 2, 0] {
                let pair = (octet >> shift) & 3;
                modifier = pair == 0 && (!modifier || polygon);
            }
        }
        self.count > width && !modifier
    }
}

// X3.110 §5.3.2.2.5. A short *final* operand is padded by the
// presentation device, not by DER. Surplus operands repeat unless the
// command explicitly reserves them. Preserve every received octet.
pub(super) fn picture<'a>(
    controls: Controls,
    body: &'a [u8],
    domain: &mut Domain,
    gl: bool,
    gr: bool,
) -> Result<(Previous, &'a [u8]), RegisteredError> {
    let (&opcode, rest) = body.split_first().ok_or(Invalid)?;
    if !((gl && (0x20..=0x3f).contains(&opcode)) || (gr && (0xa0..=0xbf).contains(&opcode))) {
        return Err(Invalid);
    }
    let (data, tail) = Operands::read(controls, rest, gl, gr);
    let len = data.count;
    let mut fields = data.bytes();
    let width = domain.coordinate_width();
    let points = len.div_ceil(width);
    match opcode | 0x80 {
        // RESET (Fig. 29): absent fields default to zero.
        0xa0 if len <= 2 => {
            if fields.next().is_some_and(|first| first & 1 != 0) {
                *domain = Domain::INITIAL;
            }
            if fields.next().is_some_and(|second| second & 0x10 != 0) {
                return Ok((Previous::ClearMacros, tail));
            }
        }
        // DOMAIN: b6 selects XY or XYZ. Both use the same total byte
        // width; projection of Z is a display rule (§5.3.2.2.4).
        0xa1 => {
            let next = Domain(fields.next().ok_or(Invalid)? | 0x80);
            if len > next.coordinate_width().saturating_add(1) {
                return Err(Invalid);
            }
            *domain = next;
        }
        // TEXT and TEXTURE: fixed data, then at most one size.
        0xa2 if (1..=width.saturating_add(2)).contains(&len) => (),
        0xa3 if (1..=width.saturating_add(1)).contains(&len) => (),
        // POINT, LINE and RECTANGLE and their SET variants.
        0xa4..=0xa9 | 0xb0..=0xb1 if len != 0 => (),
        0xaa..=0xab | 0xb2..=0xb3 if len != 0 && points.is_multiple_of(2) => (),
        // ARC takes an intermediate point, an optional end and possible
        // spline points. SET also supplies the start.
        0xac..=0xad if len != 0 => (),
        0xae..=0xaf if points >= 2 => (),
        // POLYGON: implicit closure. No intersection/area calculation.
        0xb4..=0xb5 if points >= 2 => (),
        0xb6..=0xb7 if points >= 3 => (),
        0xb8 if points <= 2 => (), // FIELD
        // INCREMENTAL POINT: at least one packed colour.
        0xb9 => {
            let bits = usize::from(fields.next().ok_or(Invalid)? & 63);
            if !(1..=48).contains(&bits) || len <= bits.div_ceil(6) {
                return Err(Invalid);
            }
        }
        0xba | 0xbb if data.incremental_moves(width, opcode & 0x7f == 0x3b) => (),
        0xbc => (), // SET COLOR: transparent or one or more colours
        0xbd if len >= 2 && matches!(fields.next(), Some(0x5c | 0xdc)) => (), // WAIT
        0xbe if len.div_ceil(domain.address_width()) <= 2 => (), // SELECT COLOR
        // BLINK cancels when empty. Only the last process can omit
        // its start delay after the address and ON/OFF intervals.
        0xbf => {
            let required = domain.address_width().saturating_add(2);
            let remaining = len.checked_rem(required.saturating_add(1)).ok_or(Invalid)?;
            if remaining != 0 && remaining < required {
                return Err(Invalid);
            }
        }
        _ => return Err(Invalid),
    }
    Ok((Previous::Picture, tail))
}
