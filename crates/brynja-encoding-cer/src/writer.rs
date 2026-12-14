//! Public framing only. Typed and streamed output share these prefixes.
use crate::{CerError, CerLimit, CerLimits, DecodeError, Reader, TagClass};
pub(crate) mod scalar;

/// Output failure. No caller bytes are included.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EncodeError {
    /// Malformed framing or an exceeded framing ceiling.
    Framing(CerError),
    /// A schema or value check failed.
    Validation(DecodeError),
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

impl From<CerError> for EncodeError {
    fn from(error: CerError) -> Self {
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
        write!(out, "CER encode: {self:?}")
    }
}

impl core::error::Error for EncodeError {}

pub(crate) const LENGTH: EncodeError = EncodeError::Framing(CerError::Limit(CerLimit::Length));

// One initial octet, up to 10 high-tag digits, a length selector and usize.
pub(crate) struct Prefix {
    bytes: [u8; 12 + core::mem::size_of::<usize>()],
    used: usize,
}

impl Prefix {
    pub(crate) fn new(
        class: TagClass,
        number: u64,
        constructed: bool,
        contents: usize,
    ) -> Result<Self, EncodeError> {
        if class == TagClass::Universal && number == 0 {
            return Err(CerError::EndOfContents.into());
        }
        let mut header = Self {
            bytes: [0; 12 + core::mem::size_of::<usize>()],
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
        if constructed {
            header.push(128)?;
        } else if contents < 128 {
            header.push(u8::try_from(contents).map_err(|_| LENGTH)?)?;
        } else {
            let bytes = contents.to_be_bytes();
            let skip = bytes.iter().take_while(|&&d| d == 0).count();
            let digits = bytes.get(skip..).ok_or(LENGTH)?;
            header.push(128 | u8::try_from(digits.len()).map_err(|_| LENGTH)?)?;
            for &digit in digits {
                header.push(digit)?;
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

/// Checked sizing of one raw, non-universal frame. No type inference.
///
/// The payload of a primitive is opaque. Constructed contents must be a
/// concatenation of complete frames, without the outer terminator. This
/// checks child framing only, not types, fragmentation or ordering. Use
/// [crate::BasicType::prepare] or [crate::schema::Schema::prepare] for CER values.
pub struct FramePlan<const STACK: usize> {
    prefix: Prefix,
    contents: usize,
    suffix: &'static [u8],
    total: usize,
    limits: CerLimits,
}

impl<const STACK: usize> FramePlan<STACK> {
    /// Use indefinite length for structures and shortest definite length otherwise.
    /// The byte ceiling includes the header and any end-of-contents.
    /// Universal tags require a typed writer. Child frames are counted
    /// and checked for structural completeness at write time.
    pub fn measure(
        class: TagClass,
        number: u64,
        constructed: bool,
        contents_len: usize,
        limits: CerLimits,
    ) -> Result<Self, EncodeError> {
        if class == TagClass::Universal {
            return Err(DecodeError::Tag.into());
        }
        let prefix = Prefix::new(class, number, constructed, contents_len)?;
        let suffix: &[u8] = if constructed { &[0, 0] } else { &[] };
        let total = prefix
            .used
            .checked_add(contents_len)
            .and_then(|n| n.checked_add(suffix.len()))
            .ok_or(LENGTH)?;
        if limits.depth > STACK {
            return Err(CerError::StackTooSmall.into());
        }
        if constructed && limits.depth == 0 {
            return Err(CerError::Limit(CerLimit::Depth).into());
        }
        if limits.nodes == 0 {
            return Err(CerError::Limit(CerLimit::Nodes).into());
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

    /// Commit the frame only after validation. On error no destination byte changes.
    pub fn write_exact(&self, contents: &[u8], output: &mut [u8]) -> Result<(), EncodeError> {
        if contents.len() != self.contents {
            return Err(EncodeError::ContentsLength);
        }
        if output.len() != self.total {
            return Err(EncodeError::DestinationLength);
        }
        let prefix = self.prefix.bytes()?;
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

pub(crate) fn check_size(total: usize, nodes: usize, limits: CerLimits) -> Result<(), EncodeError> {
    if total > limits.input_bytes {
        return Err(CerError::Limit(CerLimit::InputBytes).into());
    }
    if nodes > limits.nodes {
        return Err(CerError::Limit(CerLimit::Nodes).into());
    }
    if total.checked_add(nodes).is_none_or(|n| n > limits.work) {
        return Err(CerError::Limit(CerLimit::Work).into());
    }
    Ok(())
}
