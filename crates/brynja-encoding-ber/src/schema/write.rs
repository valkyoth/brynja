//! Staged typed BER output. Every aggregate is checked by the existing reader.

use super::{Body, Document, Schema, Slot};
use crate::{DecodeError, DecodeLimits, EncodeError as Error, LengthForm, writer::LENGTH};

pub(super) mod contents;
mod plan;
pub(super) use plan::Plan;

/// A complete public child TLV. Each child must be exactly one element.
/// The writer keeps the supplied order, including for SET and SET OF.
#[derive(Clone, Copy)]
pub struct Child<'a> {
    field: Option<usize>,
    bytes: &'a [u8],
}

impl<'a> Child<'a> {
    /// Declaration index, as returned by [super::Node::field]. Unknown
    /// extensions follow the known fields in order of appearance.
    pub const fn field(index: usize, encoded: &'a [u8]) -> Self {
        Self {
            field: Some(index),
            bytes: encoded,
        }
    }

    /// One SEQUENCE OF or SET OF item, or the child of an explicit tag.
    pub const fn item(encoded: &'a [u8]) -> Self {
        Self {
            field: None,
            bytes: encoded,
        }
    }
}

/// A component of one constructed string. Segment boundaries may split
/// character codes; the selected character rules apply to the aggregate.
#[derive(Clone, Copy)]
pub enum Segment<'a> {
    /// Data for one universal OCTET STRING component.
    Octets(&'a [u8]),
    /// One universal BIT STRING component, excluding the count octet.
    /// Only the final component may have a nonzero unused count.
    Bits {
        /// Whole data octets; low padding bits are preserved.
        data: &'a [u8],
        /// Unused bits in the last octet, 0 to 7, zero on empty data.
        unused: u8,
    },
    /// One complete component TLV, including any nested fragments.
    Encoded(&'a [u8]),
}

/// Public, bottom-up typed input. The schema supplies the effective tag.
/// A length policy applies only to the outer element. Primitive contents
/// are BER transfer octets, not host-language strings or machine layouts.
/// Constructors such as [Self::oid] and [crate::Real::encode] produce
/// primitive contents, not a binding to a type. Select the corresponding
/// schema to validate them. Public scratch may change even on error.
///
/// ```
/// use brynja_encoding_ber::schema::Input;
/// let mut scratch = [0; 8];
/// let Input::Primitive(bytes) = Input::oid(&[1, 2, 840], &mut scratch)? else {
///     unreachable!()
/// };
/// assert_eq!(bytes, [42, 0x86, 0x48]);
/// # Ok::<(), brynja_encoding_ber::EncodeError>(())
/// ```
#[derive(Clone, Copy)]
pub enum Input<'a> {
    /// Contents only. BIT STRING starts with the unused-bit count octet.
    /// Always uses the shortest definite length.
    Primitive(&'a [u8]),
    /// Complete child TLVs of a structure, collection or explicit tag.
    /// Omit an optional/defaulted component by leaving it out. A supplied
    /// default value is emitted, not discarded.
    Children(LengthForm, &'a [Child<'a>]),
    /// Constructed BIT STRING, OCTET STRING or string based on OCTET STRING.
    Segments(LengthForm, &'a [Segment<'a>]),
    /// Exactly one complete alternative of an untagged CHOICE, or one
    /// opaque TLV under an explicit framing-only descriptor. No new wrapper.
    Selected(&'a [u8]),
}

impl<'s> Schema<'s> {
    /// Exact storage required to stage the chosen representation. This
    /// checks layout and minimum resources, **not** payload validity,
    /// nested child contents or schema membership. Use [Self::prepare]
    /// to validate. No allocation, sorting or implicit default insertion.
    pub fn encoded_len<const STACK: usize>(
        self,
        input: Input<'_>,
        limits: DecodeLimits,
    ) -> Result<usize, Error> {
        Ok(Plan::<STACK>::new(self, input, limits)?.len())
    }

    /// Stage and validate a complete public encoding. The three caller
    /// work areas may change on error. Use [Document::write_exact] for
    /// transactional commit to a separate destination, or borrow the
    /// completed prefix with [Document::encoded]. Not for private values.
    ///
    /// The framing limits bound output bytes, nodes, depth and work as
    /// on read. Typed work is charged by the same reader. Staging adds
    /// linear passes over the input descriptors and emitted octets.
    ///
    /// ```
    /// use brynja_encoding_ber::{BasicType, BerLimits, DecodeLimits, LengthForm};
    /// use brynja_encoding_ber::schema::{Input, Schema, Segment, Slot};
    /// # fn example() -> Result<(), brynja_encoding_ber::EncodeError> {
    /// let limits = DecodeLimits {
    ///     framing: BerLimits { input_bytes: 10, depth: 1, nodes: 3, work: 13 },
    ///     value_bytes: 2, work: 8,
    /// };
    /// let parts = [Segment::Octets(b"a"), Segment::Octets(b"b")];
    /// let input = Input::Segments(LengthForm::Indefinite, &parts);
    /// let schema = Schema::basic(BasicType::OctetString);
    /// assert_eq!(schema.encoded_len::<1>(input, limits)?, 10);
    /// let mut stage = [0; 10];
    /// let mut slots = [Slot::EMPTY];
    /// let mut joined = [0; 2];
    /// let value = schema.prepare::<1>(input, limits, &mut stage, &mut slots, &mut joined)?;
    /// let mut out = [0; 10];
    /// value.write_exact(&mut out)?;
    /// assert_eq!(out, *b"\x24\x80\x04\x01a\x04\x01b\0\0");
    /// # Ok(()) }
    /// # example().unwrap();
    /// ```
    pub fn prepare<'a, 'w, const STACK: usize>(
        self,
        input: Input<'_>,
        limits: DecodeLimits,
        stage: &'a mut [u8],
        slots: &'w mut [Slot],
        scratch: &'a mut [u8],
    ) -> Result<Document<'s, 'a, 'w>, Error> {
        let plan = Plan::<STACK>::new(self, input, limits)?;
        let wire = stage.get_mut(..plan.len()).ok_or(Error::Workspace)?;
        let mut tail = &mut *wire;
        plan.emit(|bytes| {
            let (dst, rest) = core::mem::take(&mut tail)
                .split_at_mut_checked(bytes.len())
                .ok_or(LENGTH)?;
            dst.copy_from_slice(bytes);
            tail = rest;
            Ok(())
        })?;
        if !tail.is_empty() {
            return Err(LENGTH);
        }
        let doc = self.decode_exact::<STACK>(wire, limits, slots, scratch)?;
        input.check_children(&doc)?;
        Ok(doc)
    }
}

impl Input<'_> {
    // Checking only the concatenation could let one descriptor consume a
    // sibling's bytes, or assign a repeated tag to a different field.
    pub(super) fn check_children(self, doc: &Document<'_, '_, '_>) -> Result<(), Error> {
        let Self::Children(_, children) = self else {
            return Ok(());
        };
        let indexed = !matches!(doc.schema.body, Body::Of(..) | Body::Explicit(_));
        let mut supplied = children.iter();
        for index in 1..doc.node_count() {
            let node = doc.node(index).ok_or(DecodeError::Membership)?;
            if node.parent() == Some(0) {
                let child = supplied.next().ok_or(DecodeError::Membership)?;
                if child.field != indexed.then_some(node.field())
                    || child.bytes.len() != node.encoded().len()
                {
                    return Err(DecodeError::Membership.into());
                }
            }
        }
        if supplied.next().is_some() {
            return Err(DecodeError::Membership.into());
        }
        Ok(())
    }
}

impl Document<'_, '_, '_> {
    /// Copy the exact validated public bytes, or leave the destination
    /// untouched on a size mismatch. No normalization or DER conversion.
    pub fn write_exact(&self, destination: &mut [u8]) -> Result<(), Error> {
        let wire = self.encoded();
        if wire.len() != destination.len() {
            return Err(Error::DestinationLength);
        }
        destination.copy_from_slice(wire);
        Ok(())
    }
}
