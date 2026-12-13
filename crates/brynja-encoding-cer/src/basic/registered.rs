//! X.690 §11.4. The shared foundation owns the grammar and character
//! charts. CER chooses the lowest legal registers and requires immediate
//! use. One state spans all the validated OCTET STRING fragments.
use super::{BasicType, DecodeLimits, Error};
use brynja_encoding_asn1::__codec::{
    Adjacent, G0, G1, Pending, RegisteredError as Fault, RegisteredKind,
    controls::{self, GraphicItem, Graphics},
    g0_designation, g1_chart, replay_allowance,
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

fn registered(kind: BasicType) -> Result<RegisteredKind, Error> {
    Ok(match kind {
        BasicType::GeneralString => RegisteredKind::GeneralString,
        BasicType::GraphicString => RegisteredKind::GraphicString,
        BasicType::TeletexString => RegisteredKind::TeletexString,
        BasicType::VideotexString => RegisteredKind::VideotexString,
        BasicType::ObjectDescriptor => RegisteredKind::ObjectDescriptor,
        _ => return Err(Error::Schema),
    })
}

#[derive(Clone, Copy)]
pub(crate) enum Agreement<'a> {
    Standard,
    General(GeneralStringProfile),
    Videotex(VideotexStringProfile<'a>),
}

impl Agreement<'_> {
    pub(crate) fn custom(self) -> bool {
        match self {
            Self::Standard => false,
            Self::General(g) => g != GeneralStringProfile::STANDARD,
            Self::Videotex(VideotexStringProfile(v)) => {
                !v.definitions.is_empty()
                    || v.reentry != VideotexReentry::RequireReset
                    || v.presentation
            }
        }
    }
}

pub(super) fn validate(
    kind: BasicType,
    bytes: &[u8],
    agreement: Agreement<'_>,
    limits: &mut DecodeLimits,
) -> Result<(), Error> {
    let kind = registered(kind)?;
    let general = match agreement {
        Agreement::General(profile) => Some(profile),
        _ => None,
    };
    let videotex = if kind == RegisteredKind::VideotexString {
        let v = match agreement {
            Agreement::Videotex(profile) => profile.0,
            _ => VideotexStringProfile::new(usize::MAX).0,
        };
        if let Some(allowance) = replay_allowance(bytes, v.definitions, v.budget) {
            limits.charge(allowance)?;
        }
        Some(v)
    } else {
        None
    };
    controls::validate(kind, bytes, general, videotex, |g0| Registers {
        g0,
        g1: None,
        left: false,
        right: false,
    })
    .map_err(|e| match e {
        Fault::InvalidCharacterString => Error::Contents,
        Fault::MacroWorkLimit => Error::Work,
        _ => Error::Repertoire,
    })
}

const INVALID: Fault = Fault::InvalidCharacterString;
const UNKNOWN: Fault = Fault::UnsupportedRepertoire;
type Step<'a> = Result<(Pending, Adjacent, &'a [u8]), Fault>;

// G0 is the lowest slot for a 94-set or multibyte chart. A 96-set
// needs G1; one designation can be locked in GL, GR, both or neither.
#[derive(Clone, Copy)]
struct Registers {
    g0: G0,
    g1: Option<G1>,
    left: bool,
    right: bool,
}

impl Registers {
    fn at(self, byte: u8) -> Option<G1> {
        match byte {
            0x20..=0x7f if self.left => self.g1,
            0xa0..=0xff if self.right => self.g1,
            _ => None,
        }
    }

    fn graphic<'a>(self, item: GraphicItem, bytes: &'a [u8]) -> Step<'a> {
        let (&first, rest) = bytes.split_first().ok_or(INVALID)?;
        let GraphicItem {
            pending,
            previous,
            kind,
            ..
        } = item;
        if let Some(set) = self.at(first) {
            let cell = first | 0x80;
            if !set.accepts_prefix(pending, cell) {
                return Err(INVALID);
            }
            return Ok((set.following(cell, previous)?, set.adjacency(cell), rest));
        }
        match first {
            b' ' => Ok((pending.space()?, Adjacent::space(pending), rest)),
            0x21..=0x7e => {
                let (next, tail) = pending.consume(self.g0, first, rest)?;
                Ok((next, previous.graphic(self.g0, first, pending)?, tail))
            }
            0x7f if pending == Pending::NONE
                && !matches!(
                    kind,
                    RegisteredKind::GraphicString | RegisteredKind::ObjectDescriptor
                ) =>
            {
                Ok((Pending::NONE, Adjacent::OTHER, rest))
            }
            0xa0..=0xff => Err(UNKNOWN),
            _ => Err(INVALID),
        }
    }

    fn locking<'a>(&mut self, item: GraphicItem, left: bool, rest: &'a [u8]) -> Step<'a> {
        let locked = if left {
            &mut self.left
        } else {
            &mut self.right
        };
        if *locked || self.g1.is_none() || rest.first().is_none_or(|b| (*b < 0x80) != left) {
            return Err(INVALID);
        }
        *locked = true;
        self.graphic(item, rest)
    }

    fn single<'a>(mut self, item: GraphicItem, rest: &'a [u8]) -> Step<'a> {
        if self.g1.is_none()
            || !matches!(rest.first(), Some(0x20..=0x7f))
            || (self.left && !matches!(rest.first(), Some(0x21..=0x7e)))
        {
            return Err(UNKNOWN);
        }
        self.left = !self.left;
        self.graphic(item, rest)
    }

    fn designate_g1<'a>(&mut self, item: GraphicItem, bytes: &'a [u8]) -> Step<'a> {
        if item.pending != Pending::NONE {
            return Err(UNKNOWN);
        }
        let (&id, tail) = bytes.split_first().ok_or(INVALID)?;
        let chart = g1_chart(id)?;
        chart.check_kind(item.kind)?;
        if self.g1 == Some(chart) {
            return Err(INVALID);
        }
        self.g1 = Some(chart);
        match tail {
            [0x1b, b'~', next @ ..] => self.locking(item, false, next),
            [0x0e, next @ ..] if item.primary.locking_shifts() => self.locking(item, true, next),
            [ss, next @ ..] if item.primary.super_shift(*ss) && !self.left => {
                self.single(item, next)
            }
            [b, ..] if self.at(*b).is_some() => self.graphic(item, tail),
            _ => Err(INVALID),
        }
    }

    fn designate_g0<'a>(&mut self, item: GraphicItem, lead: u8, bytes: &'a [u8]) -> Step<'a> {
        let (chart, rest) = g0_designation(item.kind, lead, bytes)?;
        if self.g0 == chart {
            return Err(INVALID);
        }
        self.g0 = chart;
        let next = if self.left {
            match rest {
                [ss, tail @ ..] if item.primary.super_shift(*ss) => return self.single(item, tail),
                [0x0f, tail @ ..] if item.primary.locking_shifts() => {
                    self.left = false;
                    tail
                }
                _ => return Err(UNKNOWN),
            }
        } else {
            rest
        };
        if !matches!(next.first(), Some(0x21..=0x7e)) {
            return Err(INVALID);
        }
        self.graphic(item, next)
    }
}

impl Graphics for Registers {
    const IMMEDIATE: bool = true;

    fn active(self, chart: G0) -> bool {
        !self.left && self.g0 == chart
    }
    fn delete_is_graphic(self) -> bool {
        self.left
    }

    fn rpc(self, bytes: &[u8]) -> Option<&[u8]> {
        // IR 133: exactly one directly invoked character per operand.
        controls::direct_character(bytes, |pending, input| {
            let (&b, rest) = input.split_first()?;
            match self.at(b) {
                Some(g) if g.accepts_prefix(pending, b | 0x80) => {
                    Some((g.graphic(b | 0x80).ok()?, rest))
                }
                Some(_) => None,
                None if b == b' ' && pending != Pending::NONE => {
                    Some((pending.space().ok()?, rest))
                }
                None if (0x21..=0x7e).contains(&b) => {
                    let (p, tail) = pending.consume(self.g0, b, rest).ok()?;
                    (self.g0.is_multibyte() || tail.len() == rest.len()).then_some((p, tail))
                }
                None => None,
            }
        })
    }

    fn step<'a>(&mut self, item: GraphicItem, bytes: &'a [u8]) -> Step<'a> {
        match bytes {
            [ss, tail @ ..] if item.primary.super_shift(*ss) => self.single(item, tail),
            [0x0e, tail @ ..] if item.primary.locking_shifts() => self.locking(item, true, tail),
            [0x0f, tail @ ..] if item.primary.locking_shifts() => {
                if !self.left || !matches!(tail.first(), Some(0x20..=0x7f)) {
                    return Err(INVALID);
                }
                self.left = false;
                self.graphic(item, tail)
            }
            [0x1b, b'~', tail @ ..] => self.locking(item, false, tail),
            [0x1b, b'-', tail @ ..] => self.designate_g1(item, tail),
            [0x1b, lead, tail @ ..] => self.designate_g0(item, *lead, tail),
            _ => self.graphic(item, bytes),
        }
    }
}
