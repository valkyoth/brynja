//! Trusted schemas, not tag-driven dispatch. Untagged choices can nest;
//! a SET orders each by its lowest possible tag, never by the selected arm.
//! Open values require an explicit schema. An unknown extension is an error:
//! without its type the receiver cannot certify canonical contents.
//!
//! ```
//! use brynja_encoding_cer::{BasicType, CerLimits, DecodeLimits};
//! use brynja_encoding_cer::schema::{Field, Schema, Slot};
//! let fields = [Field::required(Schema::basic(BasicType::Integer)),
//!               Field::optional(Schema::basic(BasicType::Boolean))];
//! let schema = Schema::set(&fields)?;
//! let limits = DecodeLimits {
//!     framing: CerLimits { input_bytes: 10, nodes: 3, depth: 1, work: 13 },
//!     value_bytes: 1, work: 16,
//! };
//! let mut slots = [Slot::EMPTY; 3];
//! // The BOOLEAN sorts before the INTEGER, regardless of declaration order.
//! let wire = b"\x31\x80\x01\x01\xff\x02\x01\x07\0\0";
//! let doc = schema.decode_exact::<1>(wire, limits, &mut slots, &mut [])?;
//! assert_eq!(doc.child(0,0).unwrap().value().unwrap().integer()?, 7);
//! assert_eq!(doc.child(0,1).unwrap().value().unwrap().boolean(), Some(true));
//! # Ok::<(), brynja_encoding_cer::DecodeError>(())
//! ```
//!
//! Build descriptors once from trusted constants. Construction compares
//! alternatives pairwise, outside the input budgets. In addition to framing
//! costs, typed work charges tag probes, field completion, table and enum
//! entries, comparison bytes, copied and validated payload bytes, and the
//! reserved Videotex replay allowance. Fixed traversal overhead is bounded
//! by wire nodes and the maximum untagged CHOICE depth.
//!
//! Provide one [Slot] per logical element, including wrappers but not
//! fragments. Scratch holds joined payloads only. For incremental input,
//! also supply space to retain the original bytes. None of these buffers
//! are cleared; they may change on error. Use only for public data.
use crate::{
    BasicType, DecodeError as Error, DecodeLimits, GeneralStringProfile, Tag, TagClass,
    VideotexStringProfile, basic::Agreement,
};
use brynja_encoding_asn1::number;

mod associated;
mod binding;
mod choice;
mod read;
pub mod stream;
mod write;
pub use write::{Child, Input, Workspace};
#[cfg(feature = "secret-output")]
pub mod secret;
pub use associated::{External, ExternalEncoding, Identification};
pub use binding::{Bound, OpenPair};
pub use choice::MAX_CHOICE_DEPTH;
pub use read::{Decoder, Document, Node, Slot};

type Key = (u8, u64);

fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    #[cfg(feature = "secret-output")]
    {
        secret::equal(a, b).expose_public()
    }
    #[cfg(not(feature = "secret-output"))]
    {
        a == b
    }
}

fn padded_cmp(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    fn padded(bytes: &[u8], n: usize) -> impl Iterator<Item = u8> + '_ {
        bytes.iter().copied().chain(core::iter::repeat(0)).take(n)
    }
    let n = a.len().max(b.len());
    padded(a, n).cmp(padded(b, n))
}

#[derive(Clone, Copy)]
enum Body<'s> {
    Open(&'s Schema<'s>, &'s [(&'s [u8], Bound<'s>)]),
    Basic(BasicType, Agreement<'s>),
    Enumeration(&'s [&'s [u8]]),
    NamedBits(usize),
    Fields(&'s [Field<'s>], bool),
    Of(&'s Schema<'s>, usize, usize, bool),
    Explicit(&'s Schema<'s>),
    Identified(Identification<'s>),
    Choice(&'s [Schema<'s>], usize, Key),
}

/// Trusted descriptor, not a received identifier. The primitive/constructed
/// bit never distinguishes fields. Only an untagged CHOICE lacks a tag.
#[derive(Clone, Copy)]
pub struct Schema<'s> {
    tag: Option<(TagClass, u64)>,
    body: Body<'s>,
    exact: Option<&'s [u8]>,
}

#[derive(Clone, Copy)]
enum Presence<'s> {
    Required,
    Optional,
    Default(&'s [u8]),
}

/// One SEQUENCE or SET component. Address fields by declaration position.
#[derive(Clone, Copy)]
pub struct Field<'s> {
    schema: Schema<'s>,
    presence: Presence<'s>,
}

impl<'s> Field<'s> {
    /// Require exactly one occurrence.
    pub const fn required(schema: Schema<'s>) -> Self {
        Self {
            schema,
            presence: Presence::Required,
        }
    }

    /// Permit omission without a default.
    pub const fn optional(schema: Schema<'s>) -> Self {
        Self {
            schema,
            presence: Presence::Optional,
        }
    }

    /// Bind a default and its schema from an already checked constant.
    /// An explicit occurrence of these canonical bytes is prohibited.
    /// Absence never inserts a synthetic node in the received document.
    pub fn defaulted(document: &Document<'s, 's, '_>) -> Self {
        Self {
            schema: document.schema,
            presence: Presence::Default(document.encoded()),
        }
    }

    /// The caller-supplied default encoding for an absent field. Never use
    /// these bytes as part of the received message.
    pub const fn default_encoding(self) -> Option<&'s [u8]> {
        match self.presence {
            Presence::Default(bytes) => Some(bytes),
            _ => None,
        }
    }

    fn required_field(self) -> bool {
        matches!(self.presence, Presence::Required)
    }
}

impl<'s> Schema<'s> {
    const fn universal(number: u64, body: Body<'s>) -> Self {
        Self {
            tag: Some((TagClass::Universal, number)),
            body,
            exact: None,
        }
    }

    /// A basic value, including all legal fragment forms. For a closed
    /// ENUMERATED use [`Self::enumerated`] rather than syntax alone.
    pub const fn basic(kind: BasicType) -> Self {
        Self::universal(kind.tag(), Body::Basic(kind, Agreement::Standard))
    }

    /// Explicit GeneralString agreement, never inferred from the message.
    pub const fn general_string(profile: GeneralStringProfile) -> Self {
        Self::universal(
            27,
            Body::Basic(BasicType::GeneralString, Agreement::General(profile)),
        )
    }

    /// Explicit VideotexString agreement and replay limit.
    pub const fn videotex_string(profile: VideotexStringProfile<'s>) -> Self {
        Self::universal(
            21,
            Body::Basic(BasicType::VideotexString, Agreement::Videotex(profile)),
        )
    }

    /// Accept only the listed root and supported extension numbers. Each
    /// must be a distinct minimal signed INTEGER contents string.
    pub fn enumerated(allowed: &'s [&'s [u8]]) -> Result<Self, Error> {
        if allowed.is_empty()
            || allowed
                .iter()
                .enumerate()
                .any(|(i, n)| !number::minimal_integer(n) || allowed.iter().take(i).any(|p| p == n))
        {
            return Err(Error::Schema);
        }
        Ok(Self::universal(10, Body::Enumeration(allowed)))
    }

    /// A named bit list with positions below `width`. All trailing
    /// zero bits must be absent, even within the declared width.
    pub const fn named_bits(width: usize) -> Self {
        Self::universal(3, Body::NamedBits(width))
    }

    /// Replace the class and number, preserving legal forms. An untagged CHOICE needs
    /// explicit tagging; universal numbers are reserved for built-in types.
    pub fn implicit(mut self, class: TagClass, number: u64) -> Result<Self, Error> {
        if class == TagClass::Universal {
            return Err(Error::Schema);
        }
        self.tag.ok_or(Error::Schema)?;
        self.tag = Some((class, number));
        Ok(self)
    }

    /// Wrap exactly one complete value with a constructed identifier.
    pub fn explicit(&'s self, class: TagClass, number: u64) -> Result<Self, Error> {
        if class == TagClass::Universal {
            return Err(Error::Schema);
        }
        Ok(Self {
            tag: Some((class, number)),
            body: Body::Explicit(self),
            exact: None,
        })
    }

    /// Ordered components. Consecutive skippable fields and their next
    /// required field must be distinguishable without trial decoding.
    pub fn sequence(fields: &'s [Field<'s>]) -> Result<Self, Error> {
        Self::fields(fields, false)
    }
    /// Components with disjoint effective tags in canonical SET order.
    pub fn set(fields: &'s [Field<'s>]) -> Result<Self, Error> {
        Self::fields(fields, true)
    }

    fn fields(fields: &'s [Field<'s>], set: bool) -> Result<Self, Error> {
        for (i, field) in fields.iter().enumerate() {
            for previous in fields.iter().take(i).rev() {
                if !set && previous.required_field() {
                    break;
                }
                if field.schema.overlaps(&previous.schema) {
                    return Err(Error::Schema);
                }
            }
        }
        Ok(Self::universal(
            if set { 17 } else { 16 },
            Body::Fields(fields, set),
        ))
    }
    /// Homogeneous ordered collection with inclusive item bounds.
    pub fn sequence_of(&'s self, min: usize, max: usize) -> Result<Self, Error> {
        self.collection(min, max, 16)
    }
    /// Homogeneous collection, in padded encoding order; duplicates are legal.
    pub fn set_of(&'s self, min: usize, max: usize) -> Result<Self, Error> {
        self.collection(min, max, 17)
    }
    fn collection(&'s self, min: usize, max: usize, tag: u64) -> Result<Self, Error> {
        if min > max {
            return Err(Error::Schema);
        }
        Ok(Self::universal(tag, Body::Of(self, min, max, tag == 17)))
    }

    fn scalar(self) -> Option<(BasicType, Agreement<'s>)> {
        match self.body {
            Body::Basic(kind, profile) => Some((kind, profile)),
            Body::Enumeration(_) => Some((BasicType::Enumerated, Agreement::Standard)),
            Body::NamedBits(_) => Some((BasicType::BitString, Agreement::Standard)),
            _ => None,
        }
    }

    fn check_constraints(
        self,
        data: &[u8],
        unused: u8,
        limits: &mut DecodeLimits,
    ) -> Result<(), Error> {
        if let Some(expected) = self.exact {
            limits.charge(data.len().min(expected.len()))?;
            if data != expected {
                return Err(Error::Constraint);
            }
        }
        match self.body {
            Body::Enumeration(allowed) => {
                for &candidate in allowed {
                    limits.charge(1)?;
                    if candidate.len() == data.len() {
                        limits.charge(data.len())?;
                        if candidate == data {
                            return Ok(());
                        }
                    }
                }
                Err(Error::Constraint)
            }
            Body::NamedBits(width) => {
                // X.690 §11.2.2: if any bits remain, the last must be one.
                if data
                    .last()
                    .is_some_and(|last| last.trailing_zeros() != u32::from(unused))
                {
                    return Err(Error::Contents);
                }
                let bits = crate::Bits {
                    bytes: data,
                    unused,
                };
                if bits.len_bits()? > width {
                    return Err(Error::Constraint);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
