//! Registered strings use the shared control/operand grammar. BER has
//! four graphic registers and no DER immediate-use or lowest-slot rule.
use brynja_encoding_asn1::__codec::{
    Adjacent, G0, G1, Pending, RegisteredError, RegisteredKind,
    controls::{self, GraphicItem, Graphics, SingleShift},
    g0_designation, g1_chart,
};

pub use brynja_encoding_asn1::__codec::{GeneralStringProfile, controls::VideotexReentry};

/// An explicit agreement for a complete VideotexString. No definitions
/// are loaded unless the string enters the IR 108 coding system.
#[derive(Clone, Copy)]
pub struct VideotexStringProfile<'a>(controls::VideotexStringProfile<'a>);

impl<'a> VideotexStringProfile<'a> {
    /// Restrict additional work to this many octets, further capped at
    /// eight times the combined input and dictionary lengths.
    pub const fn new(budget: usize) -> Self {
        Self(controls::VideotexStringProfile {
            definitions: &[],
            budget,
            reentry: VideotexReentry::RequireReset,
            presentation: false,
        })
    }

    /// Supply complete definition records as agreed by the protocol.
    #[must_use]
    pub const fn with_definitions(mut self, bytes: &'a [u8]) -> Self {
        self.0.definitions = bytes;
        self
    }

    /// Specify what happens on re-entry within the same value.
    #[must_use]
    pub const fn with_reentry(mut self, rule: VideotexReentry) -> Self {
        self.0.reentry = rule;
        self
    }

    /// Enable X3.110 presentation syntax, without rendering it.
    #[must_use]
    pub const fn with_presentation_sequences(mut self) -> Self {
        self.0.presentation = true;
        self
    }
}

mod transport;
pub(crate) use transport::Agreement;
use transport::Facilities;
pub(super) use transport::validate;

const INVALID: RegisteredError = RegisteredError::InvalidCharacterString;
const UNKNOWN: RegisteredError = RegisteredError::UnsupportedRepertoire;
type Step<'a> = Result<(Pending, Adjacent, &'a [u8]), RegisteredError>;

#[derive(Clone, Copy)]
enum Chart {
    Small(G0), // 94 or 94 x 94, no SPACE or DELETE
    Large(G1), // 96
}

#[derive(Clone, Copy)]
struct Registers {
    slots: [Option<Chart>; 4],
    left: usize,
    right: Option<usize>,
    rules: Facilities,
}

impl Registers {
    fn chart(self, i: usize) -> Option<Chart> {
        self.slots.get(i).copied().flatten()
    }

    fn invoked(self, byte: u8) -> Option<Chart> {
        self.chart(match byte {
            0x20..=0x7f => self.left,
            0xa0..=0xff => self.right?,
            _ => return None,
        })
    }

    fn lock(&mut self, slot: usize, right: bool) -> Result<(), RegisteredError> {
        self.chart(slot).ok_or(INVALID)?;
        self.rules.lock(slot, right)?;
        if right {
            self.right = Some(slot);
        } else {
            self.left = slot;
        }
        Ok(())
    }

    fn designate<'a>(
        &mut self,
        kind: RegisteredKind,
        bytes: &'a [u8],
    ) -> Result<&'a [u8], RegisteredError> {
        let (&lead, rest) = bytes.split_first().ok_or(INVALID)?;
        let (slot, chart, tail) = match lead {
            b'('..=b'+' => {
                let (chart, tail) = g0_designation(kind, b'(', rest)?;
                (
                    lead.checked_sub(b'(').ok_or(INVALID)?,
                    Chart::Small(chart),
                    tail,
                )
            }
            b'-'..=b'/' => {
                let (&selector, tail) = rest.split_first().ok_or(INVALID)?;
                let chart = g1_chart(selector)?;
                chart.check_kind(kind)?;
                (
                    lead.checked_sub(b',').ok_or(INVALID)?,
                    Chart::Large(chart),
                    tail,
                )
            }
            b'$' | b'&' => {
                let (slot, chart, tail) = multibyte(kind, lead, rest)?;
                (slot, Chart::Small(chart), tail)
            }
            _ => return Err(UNKNOWN),
        };
        self.rules
            .designate(slot, matches!(chart, Chart::Large(_)))?;
        if slot == 1 && self.rules.automatic_right() {
            self.right = Some(1);
        }
        *self.slots.get_mut(usize::from(slot)).ok_or(INVALID)? = Some(chart);
        Ok(tail)
    }
}

// ECMA-35 Table 6: only G0 omits the intermediate for @, A and B.
// Resolve the same registered chart regardless of destination register.
fn multibyte(
    kind: RegisteredKind,
    lead: u8,
    rest: &[u8],
) -> Result<(u8, G0, &[u8]), RegisteredError> {
    match (lead, rest) {
        (b'&', [b'@', 0x1b, b'$', slot @ b')'..=b'+', b'B', tail @ ..]) => {
            let (chart, _) = g0_designation(kind, b'&', b"@\x1b$B")?;
            Ok((slot.checked_sub(b'(').ok_or(INVALID)?, chart, tail))
        }
        (b'$', [slot @ b')'..=b'+', selector, tail @ ..]) => {
            let key = [b'(', *selector];
            let spelling = if matches!(selector, b'@'..=b'B') {
                core::slice::from_ref(selector)
            } else {
                &key[..]
            };
            let (chart, _) = g0_designation(kind, b'$', spelling)?;
            Ok((slot.checked_sub(b'(').ok_or(INVALID)?, chart, tail))
        }
        _ => {
            let (chart, tail) = g0_designation(kind, lead, rest)?;
            Ok((0, chart, tail))
        }
    }
}

impl Chart {
    fn read(self, pending: Pending, previous: Adjacent, bytes: &[u8], single: bool) -> Step<'_> {
        let (&first, rest) = bytes.split_first().ok_or(INVALID)?;
        match self {
            Self::Large(chart) if matches!(first, 0x20..=0x7f | 0xa0..=0xff) => {
                let position = first | 0x80;
                if !chart.accepts_prefix(pending, position) {
                    return Err(INVALID);
                }
                Ok((
                    chart.following(position, previous)?,
                    chart.adjacency(position),
                    rest,
                ))
            }
            Self::Small(_) if first == b' ' && !single => {
                Ok((pending.space()?, Adjacent::space(pending), rest))
            }
            Self::Small(chart) if matches!(first, 0x21..=0x7e | 0xa1..=0xfe) => {
                let position = first & 0x7f;
                // Single shift covers one graphic, not an adjacent GL/GR
                // character in the previous locking state.
                let width = if single {
                    usize::from(chart.is_multibyte())
                } else {
                    3
                };
                // The longest shared lookahead is three octets: a Greek
                // mark cluster, or an IR 169 cell and its indicator. Never
                // borrow an operand from the opposite half or a control.
                let mut local = [0u8; 3];
                let mut n = 0usize;
                for (cell, &octet) in local.iter_mut().zip(rest).take(width) {
                    if (octet ^ first) & 0x80 != 0 || !(0x21..=0x7e).contains(&(octet & 0x7f)) {
                        break;
                    }
                    *cell = octet & 0x7f;
                    n = n.checked_add(1).ok_or(INVALID)?;
                }
                let (next, tail) =
                    pending.consume(chart, position, local.get(..n).ok_or(INVALID)?)?;
                let used = n.checked_sub(tail.len()).ok_or(INVALID)?;
                Ok((
                    next,
                    previous.graphic(chart, position, pending)?,
                    rest.get(used..).ok_or(INVALID)?,
                ))
            }
            _ => Err(INVALID),
        }
    }
}

impl Registers {
    fn new(chart: G0, rules: Facilities) -> Self {
        Self {
            slots: [Some(Chart::Small(chart)), None, None, None],
            left: 0,
            right: None,
            rules,
        }
    }
}

impl Graphics for Registers {
    const IMMEDIATE: bool = false;

    fn control<'a>(
        &mut self,
        kind: RegisteredKind,
        octet: u8,
        rest: &'a [u8],
    ) -> Result<(u8, &'a [u8]), RegisteredError> {
        self.rules.control(kind, octet, rest)
    }

    fn active(self, chart: G0) -> bool {
        matches!(self.chart(self.left), Some(Chart::Small(g)) if g == chart)
    }

    fn delete_is_graphic(self) -> bool {
        matches!(self.chart(self.left), Some(Chart::Large(_)))
    }

    fn rpc(self, bytes: &[u8]) -> Option<&[u8]> {
        controls::direct_character(bytes, |prefix, input| {
            let &first = input.first()?;
            let chart = self.invoked(first)?;
            if matches!(chart, Chart::Small(_)) && first == b' ' && prefix == Pending::NONE {
                return None;
            }
            let (next, _, tail) = chart.read(prefix, Adjacent::OTHER, input, false).ok()?;
            if !matches!(chart, Chart::Small(c) if c.is_multibyte())
                && input.len().checked_sub(tail.len())? != 1
            {
                return None;
            }
            Some((next, tail))
        })
    }

    fn step<'a>(&mut self, item: GraphicItem, bytes: &'a [u8]) -> Step<'a> {
        let (&first, rest) = bytes.split_first().ok_or(INVALID)?;
        let GraphicItem {
            kind,
            primary,
            pending,
            previous,
            c1_shift,
        } = item;
        let shift = if c1_shift {
            if first == 0x8e { Some(2) } else { Some(3) }
        } else if primary.super_shift(first) {
            Some(usize::from(self.left == 0))
        } else {
            primary.single_shift(first).map(|target| match target {
                SingleShift::G2 => 2,
                SingleShift::G3 => 3,
            })
        };
        if let Some(slot) = shift {
            if slot >= 2 {
                self.rules.single(slot, *rest.first().ok_or(INVALID)?)?;
            }
            return self
                .chart(slot)
                .ok_or(UNKNOWN)?
                .read(pending, previous, rest, true);
        }
        let tail = match (first, rest) {
            (0x0e | 0x0f, _) if primary.locking_shifts() => {
                self.lock(usize::from(first == 0x0e), false)?;
                rest
            }
            (0x1b, [lock @ (b'n' | b'o' | b'|'..=b'~'), tail @ ..]) => {
                let (slot, right) = match lock {
                    b'n' => (2, false),
                    b'o' => (3, false),
                    b'|' => (3, true),
                    b'}' => (2, true),
                    _ => (1, true),
                };
                self.lock(slot, right)?;
                tail
            }
            (0x1b, _) => self.designate(kind, rest)?,
            _ => {
                return self
                    .invoked(first)
                    .ok_or(UNKNOWN)?
                    .read(pending, previous, bytes, false);
            }
        };
        Ok((pending, previous, tail))
    }
}
