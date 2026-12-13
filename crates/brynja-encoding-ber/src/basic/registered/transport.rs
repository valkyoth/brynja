//! BER-only ISO 2022 transport options. An input may not grant itself
//! a facility. Match an exact caller-supplied prefix before any controls.
use super::{
    GeneralStringProfile, INVALID, RegisteredError, RegisteredKind, Registers, UNKNOWN,
    VideotexReentry, VideotexStringProfile, controls,
};
use crate::{BasicType, DecodeError as Error, DecodeLimits};
use brynja_encoding_asn1::__codec::replay_allowance;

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
enum Policy<'a> {
    Standard,
    General(GeneralStringProfile),
    Videotex(VideotexStringProfile<'a>),
}

impl Policy<'_> {
    fn custom(self) -> bool {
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

#[derive(Clone, Copy)]
pub(crate) struct Agreement<'a> {
    policy: Policy<'a>,
    prefix: &'a [u8],
}

impl<'a> Agreement<'a> {
    pub(crate) const STANDARD: Self = Self {
        policy: Policy::Standard,
        prefix: &[],
    };
    pub(crate) const fn general(g: GeneralStringProfile) -> Self {
        Self {
            policy: Policy::General(g),
            prefix: &[],
        }
    }
    pub(crate) const fn videotex(v: VideotexStringProfile<'a>) -> Self {
        Self {
            policy: Policy::Videotex(v),
            prefix: &[],
        }
    }
    pub(crate) fn custom(self) -> bool {
        !self.prefix.is_empty() || self.policy.custom()
    }
    pub(crate) fn announce(&mut self, kind: BasicType, prefix: &'a [u8]) -> Result<(), Error> {
        if prefix.is_empty() || !self.prefix.is_empty() {
            return Err(Error::Schema);
        }
        Facilities::parse(registered(kind)?, prefix)?;
        self.prefix = prefix;
        Ok(())
    }

    fn prepare<'b>(
        self,
        kind: RegisteredKind,
        bytes: &'b [u8],
        limits: &mut DecodeLimits,
        spare: &'b mut [u8],
    ) -> Result<(&'b [u8], Facilities), Error> {
        let body = bytes.strip_prefix(self.prefix).ok_or(Error::Constraint)?;
        let rules = Facilities::parse(kind, self.prefix)?;
        // GeneralString definition bodies and control strings may consume
        // more than one C1 token. Give the shared operand grammar one
        // consistent CR view. No DOCS switch is legal for this type.
        if kind == RegisteredKind::GeneralString
            && body.windows(2).any(|p| matches!(p, [0x1b, 0x40..=0x5f]))
        {
            if rules.escaped == Some(false) || body.iter().any(|b| (0x80..=0x9f).contains(b)) {
                return Err(Error::Contents);
            }
            limits.charge(body.len())?;
            let mut used = 0usize;
            let mut tail = body;
            while let Some((&b, rest)) = tail.split_first() {
                let (code, next) = match (b, rest) {
                    (0x1b, [fe @ 0x40..=0x5f, after @ ..]) => (fe ^ 0xc0, after),
                    _ => (b, rest),
                };
                *spare.get_mut(used).ok_or(Error::Workspace)? = code;
                used = used.checked_add(1).ok_or(Error::Workspace)?;
                tail = next;
            }
            return Ok((spare.get(..used).ok_or(Error::Workspace)?, rules));
        }
        if kind == RegisteredKind::GeneralString
            && rules.escaped == Some(true)
            && body.iter().any(|b| (0x80..=0x9f).contains(b))
        {
            return Err(Error::Contents);
        }
        Ok((body, rules))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Flexible,
    LeftOnly,
    G0Only,
    Split,
}

#[derive(Clone, Copy)]
pub(super) struct Facilities {
    layout: Layout,
    locking: u32,
    singles: u32,
    small_only: bool,
    escaped: Option<bool>,
    single_right: Option<bool>,
}

impl Facilities {
    fn bit(f: u8) -> u32 {
        1u32 << (f & 31)
    }

    fn parse(kind: RegisteredKind, prefix: &[u8]) -> Result<Self, Error> {
        let (chunks, tail) = prefix.as_chunks::<3>();
        if !tail.is_empty() {
            return Err(Error::Schema);
        }
        let mut flags = 0u32;
        for &[escape, space, f] in chunks {
            if (escape, space) != (0x1b, b' ')
                || !matches!(f,b'A'..=b'I'|b'K'|b'P'|b'R'..=b'W'|b'Z'..=b'\\')
            {
                return Err(Error::Schema);
            }
            flags |= Self::bit(f);
        }
        let has = |f: u8| flags & Self::bit(f) != 0;
        let mut layouts = b"ABCD".iter().copied().filter(|&f| has(f));
        let layout = match layouts.next() {
            Some(b'A') => Layout::G0Only,
            Some(b'B') => Layout::LeftOnly,
            Some(_) => Layout::Split,
            None => Layout::Flexible,
        };
        let locking = flags & b"PRSTUVW".iter().fold(0, |bits, &f| bits | Self::bit(f));
        let singles = flags & (Self::bit(b'Z') | Self::bit(b'['));
        let no_locks = matches!(layout, Layout::G0Only | Layout::Split);
        let no_controls = matches!(
            kind,
            RegisteredKind::GraphicString | RegisteredKind::ObjectDescriptor
        );
        if layouts.next().is_some()
            || (no_locks && locking != 0)
            || (layout == Layout::LeftOnly && b"SUW\\".iter().any(|&b| has(b)))
            || (has(b'F') && has(b'G'))
            || (has(b'H') && has(b'I'))
            || (no_controls && (has(b'F') || has(b'G')))
        {
            return Err(Error::Schema);
        }
        Ok(Self {
            layout,
            locking,
            singles,
            small_only: has(b'H'),
            escaped: (has(b'F') || has(b'G')).then_some(has(b'F')),
            single_right: if has(b'\\') {
                Some(true)
            } else if matches!(layout, Layout::G0Only | Layout::LeftOnly) {
                Some(false)
            } else {
                None
            },
        })
    }

    pub(super) fn automatic_right(self) -> bool {
        self.layout == Layout::Split
    }

    pub(super) fn lock(self, slot: usize, right: bool) -> Result<(), RegisteredError> {
        let facility = match (slot, right) {
            (0, false) => b'P',
            (1, false) => b'R',
            (1, true) => b'S',
            (2, false) => b'T',
            (2, true) => b'U',
            (3, false) => b'V',
            (3, true) => b'W',
            _ => return Err(UNKNOWN),
        };
        if self.locking != 0 && self.locking & Self::bit(facility) == 0 {
            return Err(UNKNOWN);
        }
        match self.layout {
            Layout::Flexible => Ok(()),
            Layout::LeftOnly if !right && slot < 2 => Ok(()),
            _ => Err(UNKNOWN),
        }
    }

    pub(super) fn designate(self, slot: u8, large: bool) -> Result<(), RegisteredError> {
        if self.small_only && large || self.layout == Layout::G0Only && slot != 0 {
            return Err(UNKNOWN);
        }
        Ok(())
    }

    pub(super) fn single(&mut self, slot: usize, operand: u8) -> Result<(), RegisteredError> {
        let facility = match slot {
            2 => b'Z',
            3 => b'[',
            _ => return Err(UNKNOWN),
        };
        if self.singles != 0 && self.singles & Self::bit(facility) == 0 {
            return Err(UNKNOWN);
        }
        let right = operand >= 128;
        if *self.single_right.get_or_insert(right) != right {
            return Err(INVALID);
        }
        Ok(())
    }

    // IR 73 / IR 107 have no nested definition strings. Resolve C1 only at
    // item boundaries, never inside another coding system (IR 108).
    pub(super) fn control<'a>(
        &mut self,
        kind: RegisteredKind,
        octet: u8,
        rest: &'a [u8],
    ) -> Result<(u8, &'a [u8]), RegisteredError> {
        if matches!(
            kind,
            RegisteredKind::VideotexString | RegisteredKind::TeletexString
        ) {
            let (escaped, code, tail) = match (octet, rest) {
                (0x1b, [fe @ 0x40..=0x5f, after @ ..]) => (true, fe ^ 0xc0, after),
                (0x80..=0x9f, _) => (false, octet, rest),
                _ => return Ok((octet, rest)),
            };
            if *self.escaped.get_or_insert(escaped) != escaped {
                return Err(INVALID);
            }
            return Ok((code, tail));
        }
        Ok((octet, rest))
    }
}
pub(in super::super) fn validate(
    kind: BasicType,
    bytes: &[u8],
    agreement: Agreement<'_>,
    limits: &mut DecodeLimits,
    spare: &mut [u8],
) -> Result<(), Error> {
    let kind = registered(kind)?;
    let (bytes, rules) = agreement.prepare(kind, bytes, limits, spare)?;
    let general = match agreement.policy {
        Policy::General(g) => Some(g),
        _ => None,
    };
    let videotex = if kind == RegisteredKind::VideotexString {
        let v = match agreement.policy {
            Policy::Videotex(profile) => profile.0,
            _ => VideotexStringProfile::new(usize::MAX).0,
        };
        if let Some(allowance) = replay_allowance(bytes, v.definitions, v.budget) {
            limits.charge(allowance)?;
        }
        Some(v)
    } else {
        None
    };
    controls::validate::<Registers>(kind, bytes, general, videotex, |g| Registers::new(g, rules))
        .map_err(|e| match e {
            RegisteredError::InvalidCharacterString => Error::Contents,
            RegisteredError::MacroWorkLimit => Error::Work,
            _ => Error::Repertoire,
        })
}
