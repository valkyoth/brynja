//! Known-length, transactional framing of public DER data.

use crate::{DerError, DerLimits, Reader, TagClass};

#[cfg(kani)]
mod proofs;
#[cfg(test)]
mod tests;

// One identifier octet, up to ten base-128 groups for a u64, one length
// octet and at most size_of::<usize>() big-endian length octets.
const HEADER_CAPACITY: usize = 12 + size_of::<usize>();

/// Failure to emit one complete public frame. No output byte is modified on error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DerWriteError {
    /// A tag, length, resource ceiling or constructed child failed the framing rules.
    Framing(DerError),
    /// The caller supplied a different contents length from the one measured.
    ContentsLength,
    /// The destination is shorter or longer than the measured frame.
    DestinationLength,
}

impl From<DerError> for DerWriteError {
    fn from(error: DerError) -> Self {
        Self::Framing(error)
    }
}

/// A checked size and minimal header for one public definite-length TLV.
///
/// The plan binds the tag, form, contents length and limits, not the contents
/// bytes. A primitive payload is opaque. Constructed payloads must be complete
/// child frames. Neither the outer nor any child tag is checked for its
/// type-specific form, value or ordering. For example, successful framing
/// does not make a primitive SEQUENCE valid or sort a SET OF.
/// No payload is buffered. This is not a typed DER or secret-key serializer.
///
/// ```
/// use brynja_encoding_der::{DerFramePlan, DerLimits, TagClass};
/// let limits = DerLimits::builder()
///     .input_bytes(5).unwrap().depth(1).unwrap().nodes(2).unwrap()
///     .children(1).unwrap().identifier_octets(1).unwrap().length_octets(1).unwrap()
///     .value_bytes(3).unwrap().work(8).unwrap().build().unwrap();
/// let plan = DerFramePlan::<1>::measure(TagClass::Universal, 16, true, 3, limits).unwrap();
/// let mut output = [0; 5];
/// assert_eq!(plan.encoded_len(), output.len());
/// plan.write_exact(&[0x04, 1, 0xab], &mut output).unwrap();
/// assert_eq!(output, [0x30, 3, 0x04, 1, 0xab]);
/// ```
pub struct DerFramePlan<const STACK: usize> {
    header: Header,
    contents_len: usize,
    encoded_len: usize,
    constructed: bool,
    limits: DerLimits,
}

impl<const STACK: usize> DerFramePlan<STACK> {
    /// Measures one frame without reading a payload or writing to a destination.
    ///
    /// The input-byte ceiling bounds the complete emitted frame. Work is
    /// charged as in [`Reader`]: the full outer length, plus the encoded
    /// length of every descendant visited during [`Self::write_exact`].
    pub fn measure(
        class: TagClass,
        number: u64,
        constructed: bool,
        contents_len: usize,
        limits: DerLimits,
    ) -> Result<Self, DerWriteError> {
        if limits.depth() == 0
            || limits.depth() > STACK
            || limits.identifier_octets() == 0
            || limits.length_octets() == 0
        {
            return Err(DerError::InvalidLimits.into());
        }
        if class == TagClass::Universal && number == 0 {
            return Err(DerError::EndOfContents.into());
        }
        let mut header = Header {
            bytes: [0; HEADER_CAPACITY],
            used: 0,
        };
        header.identifier(class, number, constructed)?;
        let identifier_len = header.used;
        if identifier_len > limits.identifier_octets() {
            return Err(DerError::IdentifierOctetsLimit.into());
        }
        header.length(contents_len)?;
        if header.octets_since(identifier_len)? > limits.length_octets() {
            return Err(DerError::LengthOctetsLimit.into());
        }
        let encoded_len = header
            .used
            .checked_add(contents_len)
            .ok_or(DerError::LengthOverflow)?;
        if contents_len > limits.value_bytes() {
            return Err(DerError::ValueLimit.into());
        }
        if encoded_len > limits.input_bytes() {
            return Err(DerError::InputLimit.into());
        }
        if limits.nodes() == 0 {
            return Err(DerError::NodeLimit.into());
        }
        if limits.children() == 0 {
            return Err(DerError::ChildLimit.into());
        }
        if encoded_len > limits.work() {
            return Err(DerError::WorkLimit.into());
        }
        Ok(Self {
            header,
            contents_len,
            encoded_len,
            constructed,
            limits,
        })
    }

    /// Exact destination size, including the complete identifier and length.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        self.encoded_len
    }

    // Schema assembly stages a complete frame before checking its children.
    pub(crate) fn prefix(&self) -> Result<&[u8], DerWriteError> {
        self.header
            .bytes
            .get(..self.header.used)
            .ok_or(DerError::LengthOverflow.into())
    }

    /// Writes exactly one frame or leaves the entire destination unchanged.
    ///
    /// Pass an exact subslice if using a larger caller-owned buffer. Separate
    /// shared input and exclusive output borrows rule out overlap in safe Rust.
    /// All size and child-framing checks finish before the first copy.
    ///
    /// ```compile_fail,E0502
    /// use brynja_encoding_der::{DerFramePlan, DerWriteError};
    /// fn overlapping(plan: &DerFramePlan<4>, bytes: &mut [u8]) -> Result<(), DerWriteError> {
    ///     plan.write_exact(&bytes[2..], bytes)
    /// }
    /// ```
    pub fn write_exact(&self, contents: &[u8], output: &mut [u8]) -> Result<(), DerWriteError> {
        if contents.len() != self.contents_len {
            return Err(DerWriteError::ContentsLength);
        }
        if output.len() != self.encoded_len {
            return Err(DerWriteError::DestinationLength);
        }
        if self.constructed {
            let mut reader = Reader::inside_planned_root(PlannedChildren(contents, self))?;
            while reader.next_event()?.is_some() {}
        }
        let header = self.prefix()?;
        let (prefix, payload) = output
            .split_at_mut_checked(header.len())
            .ok_or(DerWriteError::DestinationLength)?;
        // The split fixes the prefix length. Confirm the second copy's length
        // before committing the first one, without relying on a panic for rollback.
        if payload.len() != contents.len() {
            return Err(DerWriteError::DestinationLength);
        }
        prefix.copy_from_slice(header);
        payload.copy_from_slice(contents);
        Ok(())
    }
}

// Only this module can pair checked contents with their measured outer frame.
pub(crate) struct PlannedChildren<'a, const STACK: usize>(&'a [u8], &'a DerFramePlan<STACK>);

impl<'a, const STACK: usize> PlannedChildren<'a, STACK> {
    pub(crate) fn parts(self) -> (&'a [u8], DerLimits, usize) {
        (self.0, self.1.limits, self.1.encoded_len)
    }
}

struct Header {
    bytes: [u8; HEADER_CAPACITY],
    used: usize,
}

impl Header {
    fn octets_since(&self, start: usize) -> Result<usize, DerError> {
        self.used.checked_sub(start).ok_or(DerError::LengthOverflow)
    }

    fn push(&mut self, byte: u8) -> Result<(), DerError> {
        *self
            .bytes
            .get_mut(self.used)
            .ok_or(DerError::LengthOverflow)? = byte;
        self.used = self.used.checked_add(1).ok_or(DerError::LengthOverflow)?;
        Ok(())
    }

    fn identifier(
        &mut self,
        class: TagClass,
        number: u64,
        constructed: bool,
    ) -> Result<(), DerError> {
        let class_bits = match class {
            TagClass::Universal => 0,
            TagClass::Application => 0x40,
            TagClass::ContextSpecific => 0x80,
            TagClass::Private => 0xc0,
        };
        let flags = class_bits | if constructed { 0x20 } else { 0 };
        if number < 31 {
            return self.push(flags | u8::try_from(number).map_err(|_| DerError::TagOverflow)?);
        }
        self.push(flags | 0x1f)?;
        let mut started = false;
        for shift in (0..=63).rev().step_by(7) {
            let group =
                u8::try_from((number >> shift) & 0x7f).map_err(|_| DerError::TagOverflow)?;
            if started || group != 0 {
                started = true;
                self.push(group | if shift == 0 { 0 } else { 0x80 })?;
            }
        }
        Ok(())
    }

    fn length(&mut self, length: usize) -> Result<(), DerError> {
        if length < 128 {
            return self.push(u8::try_from(length).map_err(|_| DerError::LengthOverflow)?);
        }
        let bytes = length.to_be_bytes();
        let first = bytes
            .iter()
            .position(|b| *b != 0)
            .ok_or(DerError::LengthOverflow)?;
        let digits = bytes.get(first..).ok_or(DerError::LengthOverflow)?;
        self.push(0x80 | u8::try_from(digits.len()).map_err(|_| DerError::LengthOverflow)?)?;
        for &byte in digits {
            self.push(byte)?;
        }
        Ok(())
    }
}
