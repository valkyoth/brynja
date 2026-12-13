//! Definite and indefinite BER framing. Typed writers use the same prefixes.
use crate::{BerError, BerLimit, BerLimits, DecodeError, Reader, TagClass};

/// How to spell the length of one BER element. Does not change child encodings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LengthForm {
    /// Short form below 128, otherwise the smallest possible long form.
    Definite,
    /// Exactly this many big-endian length digits (1..=126), left-padded
    /// with zeroes. A length that will not fit is rejected, never truncated.
    Long(u8),
    /// Constructed only. Includes the required end-of-contents on close.
    Indefinite,
}

/// Output failure. No caller bytes are included.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EncodeError {
    /// Malformed framing or an exceeded framing ceiling.
    Framing(BerError),
    /// A schema or value check failed.
    Validation(DecodeError),
    /// Invalid or insufficient requested long-form width.
    LengthWidth,
    /// Contents did not match the announced extent.
    ContentsLength,
    /// The output was not exactly the size of the encoding.
    DestinationLength,
    /// Not enough caller storage for preparing the value.
    Workspace,
    /// Operation out of order or the stream has already stopped.
    State,
    /// A public sink stopped making progress or violated its contract.
    Sink,
}

impl From<BerError> for EncodeError {
    fn from(error: BerError) -> Self {
        Self::Framing(error)
    }
}

impl From<DecodeError> for EncodeError {
    fn from(error: DecodeError) -> Self {
        match error {
            DecodeError::Framing(error) => Self::Framing(error),
            _ => Self::Validation(error),
        }
    }
}

impl core::fmt::Display for EncodeError {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(out, "BER encode: {self:?}")
    }
}

impl core::error::Error for EncodeError {}

pub(crate) const LENGTH: EncodeError = EncodeError::Framing(BerError::Limit(BerLimit::Length));

// Initial identifier, ten base-128 groups for u64, length selector and
// up to 126 digits, including any requested leading zeroes.
pub(crate) struct Prefix {
    bytes: [u8; 138],
    used: usize,
}

impl Prefix {
    pub(crate) fn new(
        class: TagClass,
        number: u64,
        constructed: bool,
        contents: usize,
        form: LengthForm,
    ) -> Result<Self, EncodeError> {
        if class == TagClass::Universal && number == 0 {
            return Err(BerError::EndOfContents.into());
        }
        let mut header = Self {
            bytes: [0; 138],
            used: 0,
        };
        let flags = match class {
            TagClass::Universal => 0,
            TagClass::Application => 0x40,
            TagClass::ContextSpecific => 0x80,
            TagClass::Private => 0xc0,
        } | if constructed { 0x20 } else { 0 };
        if number < 31 {
            header.push(flags | u8::try_from(number).map_err(|_| LENGTH)?)?;
        } else {
            header.push(flags | 31)?;
            let mut started = false;
            for shift in (0..=63).rev().step_by(7) {
                let digit = u8::try_from((number >> shift) & 127).map_err(|_| LENGTH)?;
                if started || digit != 0 {
                    started = true;
                    header.push(if shift == 0 { digit } else { digit | 128 })?;
                }
            }
        }
        match form {
            LengthForm::Indefinite if !constructed => {
                return Err(BerError::IndefinitePrimitive.into());
            }
            LengthForm::Indefinite => header.push(128)?,
            LengthForm::Definite if contents < 128 => {
                header.push(u8::try_from(contents).map_err(|_| LENGTH)?)?;
            }
            _ => {
                let bytes = contents.to_be_bytes();
                let skip = bytes.iter().take_while(|&&d| d == 0).count();
                let tail = bytes.get(skip..).ok_or(LENGTH)?;
                let width = match form {
                    LengthForm::Long(n) if (1..=126).contains(&n) => n,
                    LengthForm::Definite => u8::try_from(tail.len()).map_err(|_| LENGTH)?,
                    _ => return Err(EncodeError::LengthWidth),
                };
                let pad = usize::from(width)
                    .checked_sub(tail.len())
                    .ok_or(EncodeError::LengthWidth)?;
                header.push(128 | width)?;
                // Skip over already-zero digits.
                header.used = header.used.checked_add(pad).ok_or(LENGTH)?;
                for &digit in tail {
                    header.push(digit)?;
                }
            }
        }
        Ok(header)
    }

    fn push(&mut self, byte: u8) -> Result<(), EncodeError> {
        *self.bytes.get_mut(self.used).ok_or(LENGTH)? = byte;
        self.used = self.used.checked_add(1).ok_or(LENGTH)?;
        Ok(())
    }

    pub(crate) fn bytes(&self) -> Result<&[u8], EncodeError> {
        self.bytes.get(..self.used).ok_or(LENGTH)
    }
}

/// Checked sizing of one public BER frame. No allocation or type inference.
///
/// The payload of a primitive is opaque. Constructed contents must be a
/// concatenation of complete frames, without the outer terminator. This
/// is framing only; use [`crate::schema::Schema::prepare`] for typed output.
pub struct BerFramePlan<const STACK: usize> {
    prefix: Prefix,
    contents: usize,
    suffix: &'static [u8],
    total: usize,
    limits: BerLimits,
}

impl<const STACK: usize> BerFramePlan<STACK> {
    /// Select a minimal identifier and the requested length spelling.
    /// The byte ceiling includes the header and any end-of-contents.
    /// Children are counted and validated at write time.
    pub fn measure(
        class: TagClass,
        number: u64,
        constructed: bool,
        contents_len: usize,
        form: LengthForm,
        limits: BerLimits,
    ) -> Result<Self, EncodeError> {
        let prefix = Prefix::new(class, number, constructed, contents_len, form)?;
        let suffix: &[u8] = if form == LengthForm::Indefinite {
            &[0, 0]
        } else {
            &[]
        };
        let total = prefix
            .used
            .checked_add(contents_len)
            .and_then(|n| n.checked_add(suffix.len()))
            .ok_or(LENGTH)?;
        if limits.depth > STACK {
            return Err(BerError::StackTooSmall.into());
        }
        if constructed && limits.depth == 0 {
            return Err(BerError::Limit(BerLimit::Depth).into());
        }
        if limits.nodes == 0 {
            return Err(BerError::Limit(BerLimit::Nodes).into());
        }
        check_size(total, 1, limits)?;
        Ok(Self {
            prefix,
            contents: contents_len,
            suffix,
            total,
            limits,
        })
    }

    /// Exact octets needed, including a terminator for indefinite output.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        self.total
    }

    pub(crate) fn prefix(&self) -> Result<&[u8], EncodeError> {
        self.prefix.bytes()
    }

    pub(crate) const fn suffix(&self) -> &[u8] {
        self.suffix
    }

    /// Commit the frame only after validation. On error no destination byte changes.
    pub fn write_exact(&self, contents: &[u8], output: &mut [u8]) -> Result<(), EncodeError> {
        if contents.len() != self.contents {
            return Err(EncodeError::ContentsLength);
        }
        if output.len() != self.total {
            return Err(EncodeError::DestinationLength);
        }
        let prefix = self.prefix()?;
        let mut reader = Reader::<STACK>::new(self.limits)?;
        reader.feed(prefix)?;
        reader.feed(contents)?;
        reader.feed(self.suffix)?;
        reader.finish()?;
        let (head, rest) = output.split_at_mut_checked(prefix.len()).ok_or(LENGTH)?;
        let (body, end) = rest.split_at_mut_checked(contents.len()).ok_or(LENGTH)?;
        if end.len() != self.suffix.len() {
            return Err(LENGTH);
        }
        head.copy_from_slice(prefix);
        body.copy_from_slice(contents);
        end.copy_from_slice(self.suffix);
        Ok(())
    }
}

pub(crate) fn check_size(total: usize, nodes: usize, limits: BerLimits) -> Result<(), EncodeError> {
    if total > limits.input_bytes {
        return Err(BerError::Limit(BerLimit::InputBytes).into());
    }
    if nodes > limits.nodes {
        return Err(BerError::Limit(BerLimit::Nodes).into());
    }
    if total.checked_add(nodes).is_none_or(|n| n > limits.work) {
        return Err(BerError::Limit(BerLimit::Work).into());
    }
    Ok(())
}
