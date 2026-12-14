//! Staged, schema-checked CER output. No BER length or segment choices.
use super::{Body, Document, Schema, Slot};
use crate::{BasicType, DecodeError, DecodeLimits, EncodeError as Error, writer::LENGTH};

pub(super) mod contents;
mod order;
mod plan;
pub(super) use plan::Plan;

/// A complete public child encoding. The parent checks both the exact
/// boundary and the declaration index. Never concatenate siblings in one child.
#[derive(Clone, Copy)]
pub struct Child<'a> {
    pub(super) field: Option<usize>,
    pub(super) bytes: &'a [u8],
}

impl<'a> Child<'a> {
    /// Component of a SEQUENCE, SET, associated type or bound open pair.
    /// Use the field's declaration index, not its position on the wire.
    pub const fn field(index: usize, encoded: &'a [u8]) -> Self {
        Self {
            field: Some(index),
            bytes: encoded,
        }
    }

    /// One SEQUENCE OF or SET OF item or the sole child of an explicit tag.
    pub const fn item(encoded: &'a [u8]) -> Self {
        Self {
            field: None,
            bytes: encoded,
        }
    }
}

/// Public, bottom-up value input. The trusted schema supplies the effective
/// tag. Supply logical contents once; no caller-selected length form,
/// constructed bit or fragment boundaries. For example, an implicitly tagged
/// UTF8String takes the same UTF-8 bytes as its untagged counterpart.
#[derive(Clone, Copy)]
pub enum Input<'a> {
    /// Canonical contents without tag, length or segmentation. BIT STRING
    /// starts with an unused-bit count. Use [Self::bits] to supply it separately.
    Primitive(&'a [u8]),
    /// BIT STRING payload and number of low unused bits (0 to 7, all zero).
    Bits {
        /// Whole data octets; no count octet.
        data: &'a [u8],
        /// Unused bits in the last octet, zero for an empty payload.
        unused: u8,
    },
    /// Complete child TLVs. Use declaration order for SEQUENCE; SET and
    /// SET OF may be supplied in any order. Equal DEFAULTs are omitted.
    Children(&'a [Child<'a>]),
    /// One complete alternative of an untagged CHOICE. No new wrapper.
    Selected(&'a [u8]),
}

/// Caller storage for [Schema::prepare] and the optional guarded writer.
/// This storage is separate from the exact output. Public operations may
/// change it on error and do not clear it.
pub struct Workspace<'a> {
    /// One slot per logical element in the resulting document, not fragments.
    pub slots: &'a mut [Slot],
    /// Joined payloads for all fragmented strings, excluding BIT STRING counts.
    pub scratch: &'a mut [u8],
    /// One index per supplied direct SET or SET OF child, including defaults.
    /// An empty slice suffices for zero or one child and for all other types.
    pub order: &'a mut [usize],
}

impl<'a> Workspace<'a> {
    /// For an encoding that needs no string assembly or sorting.
    pub fn from_slots(slots: &'a mut [Slot]) -> Self {
        Self {
            slots,
            scratch: &mut [],
            order: &mut [],
        }
    }
}

// Input paths share layout, ordering and emission, not public conversions.
// Borrow child descriptors directly; a large collection never grows the stack.
#[derive(Clone, Copy)]
pub(super) enum List<'a> {
    Public(&'a [Child<'a>]),
    #[cfg(feature = "secret-output")]
    Guarded(&'a [super::secret::Child<'a>]),
}

impl<'a> List<'a> {
    fn len(self) -> usize {
        match self {
            Self::Public(s) => s.len(),
            #[cfg(feature = "secret-output")]
            Self::Guarded(s) => s.len(),
        }
    }

    fn get(self, i: usize) -> Result<Child<'a>, Error> {
        match self {
            Self::Public(s) => s.get(i).copied(),
            #[cfg(feature = "secret-output")]
            Self::Guarded(s) => s.get(i).map(|child| child.0),
        }
        .ok_or(Error::Workspace)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Source<'a> {
    Value(&'a [u8], Option<u8>),
    Children(List<'a>),
    Selected(&'a [u8]),
}

impl<'a> From<Input<'a>> for Source<'a> {
    fn from(value: Input<'a>) -> Self {
        match value {
            Input::Primitive(bytes) => Self::Value(bytes, None),
            Input::Bits { data, unused } => Self::Value(data, Some(unused)),
            Input::Children(children) => Self::Children(List::Public(children)),
            Input::Selected(tlv) => Self::Selected(tlv),
        }
    }
}

impl<'s> Schema<'s> {
    /// Exact staging size after omission and fragmentation. Checks layout
    /// and minimum resources, not full membership, sorting cost or validity.
    /// Always [prepare](Self::prepare) before releasing any bytes.
    pub fn encoded_len<const STACK: usize>(
        self,
        input: Input<'_>,
        limits: DecodeLimits,
    ) -> Result<usize, Error> {
        Ok(Plan::new::<STACK>(self, input.into(), limits)?.len())
    }

    /// Stage one public value, then check it with the same strict reader
    /// and limits. Typed work also charges descriptor visits, comparison
    /// bytes, and ordering. Stage and workspace may change on error. Only
    /// commit the successful [Document] via [Document::write_exact] or
    /// [Document::encoded]. Not for private data.
    pub fn prepare<'a, 'w, const STACK: usize>(
        self,
        input: Input<'_>,
        limits: DecodeLimits,
        stage: &'a mut [u8],
        workspace: Workspace<'w>,
    ) -> Result<Document<'s, 'a, 'w>, Error>
    where
        'w: 'a,
    {
        let plan = Plan::new::<STACK>(self, input.into(), limits)?;
        let wire = stage.get_mut(..plan.len()).ok_or(Error::Workspace)?;
        let checked = plan.stage(wire, workspace.order)?;
        let doc =
            self.decode_exact::<STACK>(wire, checked.limits, workspace.slots, workspace.scratch)?;
        checked.children(&doc)?;
        Ok(doc)
    }
}

impl BasicType {
    /// Size a public untagged value. See [Schema::encoded_len].
    pub fn encoded_len<const STACK: usize>(
        self,
        input: Input<'_>,
        limits: DecodeLimits,
    ) -> Result<usize, Error> {
        Schema::basic(self).encoded_len::<STACK>(input, limits)
    }

    /// Check and stage one untagged value. Pass separate scratch for a
    /// segmented payload. Use [Schema::prepare] for profiles and constraints.
    pub fn prepare<'a, const STACK: usize>(
        self,
        input: Input<'_>,
        limits: DecodeLimits,
        stage: &'a mut [u8],
        scratch: &'a mut [u8],
    ) -> Result<crate::BasicValue<'a>, Error> {
        let mut slots = [Slot::EMPTY];
        let plan = Plan::new::<STACK>(Schema::basic(self), input.into(), limits)?;
        let wire = stage.get_mut(..plan.len()).ok_or(Error::Workspace)?;
        let checked = plan.stage(wire, &mut [])?;
        let doc =
            Schema::basic(self).decode_exact::<STACK>(wire, checked.limits, &mut slots, scratch)?;
        doc.node(0)
            .and_then(|n| n.value())
            .ok_or(DecodeError::Contents.into())
    }
}

fn commit(wire: &[u8], destination: &mut [u8]) -> Result<(), Error> {
    if wire.len() != destination.len() {
        return Err(Error::DestinationLength);
    }
    destination.copy_from_slice(wire);
    Ok(())
}

impl Document<'_, '_, '_> {
    /// Copy the complete validated public encoding or leave the output untouched.
    pub fn write_exact(&self, destination: &mut [u8]) -> Result<(), Error> {
        commit(self.encoded(), destination)
    }
}

impl crate::BasicValue<'_> {
    /// Transactional copy of this exact encoding, preserving any implicit tag.
    pub fn write_exact(&self, destination: &mut [u8]) -> Result<(), Error> {
        commit(self.encoded(), destination)
    }
}
