//! Trusted, borrowed descriptions of public BER data.
//!
//! No tag selects a decoder unless the application put that alternative in
//! the schema. In particular there is no "any universal string" fallback.
//! Select open types and historical character profiles deliberately.
//!
//! ```
//! use brynja_encoding_ber::{BasicType, BerLimits, DecodeLimits};
//! use brynja_encoding_ber::schema::{Field, Schema, Slot};
//! # fn example() -> Result<(), brynja_encoding_ber::DecodeError> {
//! let fields = [Field::required(Schema::basic(BasicType::Integer)),
//!               Field::optional(Schema::basic(BasicType::Boolean))];
//! let schema = Schema::set(&fields)?;
//! let limits = DecodeLimits {
//!     framing: BerLimits { input_bytes: 64, nodes: 8, depth: 2, work: 72 },
//!     value_bytes: 32, work: 128,
//! };
//! // Indefinite SET, reverse declaration order, and a non-DER TRUE.
//! let wire = b"\x31\x80\x01\x01\x01\x02\x01\x07\0\0";
//! let mut slots = [Slot::EMPTY; 3];
//! let doc = schema.decode_exact::<2>(wire, limits, &mut slots, &mut [])?;
//! assert_eq!(doc.child(0, 0).unwrap().value().unwrap().integer()?, 7);
//! assert_eq!(doc.child(0, 1).unwrap().value().unwrap().boolean(), Some(true));
//! assert_eq!(doc.encoded(), wire);
//! # Ok(()) }
//! # example().unwrap();
//! ```
//!
//! Build and reuse descriptors from trusted application data. Construction
//! checks overlaps pairwise and validates constants outside the input budget.
//! Flatten untagged nested choices or explicitly wrap them. The effective
//! tags of an open field are those of its bound schema. An encoding prefix
//! that does not change tags adds no wire wrapper (X.690 §8.14.1).
//!
//! # Bounds
//!
//! [`DecodeLimits::framing`] accounts for all wire nodes and octets, including
//! fragments. Typed work counts tag alternatives visited, SET duplicate
//! probes, fields at completion, table entries and selector octets compared,
//! opaque selections, octets copied for assembly, logical payload
//! octets validated, a second pass for ESC Fe GeneralString, enum candidates and compared octets, and the allowance
//! reserved for IR 108 replay. The remaining parser steps are bounded by
//! framing work. Slots are needed for semantic nodes only; constructed
//! strings also need scratch for the sum of their data octets. GeneralString
//! with ESC Fe controls needs additional temporary space for its single-byte
//! view; reserve up to one more payload length, reusable across nodes.
//! On failure
//! caller storage may have changed, but no document is returned. All storage
//! here is for public data. Size fixed stacks and caller-provided buffers
//! appropriately for your platform.
use crate::{
    BasicType, DecodeError as Error, DecodeLimits, GeneralStringProfile, Tag, TagClass,
    VideotexStringProfile, basic::Agreement,
};
use brynja_encoding_asn1::number;

mod associated;
mod binding;
mod read;
#[cfg(feature = "secret-output")]
pub mod secret;
mod write;
pub use associated::{External, ExternalEncoding, Identification};
pub use binding::{Bound, OpenPair};
pub use read::{Decoder, Document, Node, Slot};
pub use write::{Child, Input, Segment};

#[derive(Clone, Copy)]
enum Body<'s> {
    Opaque,
    Open(&'s Schema<'s>, &'s [(&'s [u8], Bound<'s>)]),
    Basic(BasicType, Agreement<'s>),
    Enumeration(&'s [&'s [u8]]),
    NamedBits(usize),
    Fields(&'s [Field<'s>], bool),
    Extensions(&'s [Field<'s>], &'s [Field<'s>], bool),
    Of(&'s Schema<'s>, usize, usize),
    Explicit(&'s Schema<'s>),
    Identified(Identification<'s>),
    Choice(&'s [Schema<'s>]),
    ExtensibleChoice(&'s [Schema<'s>]),
}

/// Trusted descriptor, not a received identifier. The primitive/constructed
/// bit never distinguishes fields. Some BER types permit either form.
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
    /// Require exactly one occurrence. In an extensible SEQUENCE or SET,
    /// this is valid only in the root, never in the additions.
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
    /// BER permits explicit transmission, even of the default itself.
    /// Absence never inserts a synthetic node in the received document.
    pub fn defaulted(document: &Document<'s, 's, '_>) -> Self {
        Self {
            schema: document.schema,
            presence: Presence::Default(document.encoded()),
        }
    }

    /// The caller-supplied default encoding for an absent field. Never use
    /// these bytes as part of the received message or for BER equality.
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
    /// Accept one framed TLV without interpreting its contents. Even nested
    /// frames must be complete and fit the framing limits. Inspect the
    /// original bytes with [Node::encoded]; [Node::value] returns None.
    /// This is not validation of a particular ASN.1 type.
    pub const fn opaque() -> Self {
        Self {
            tag: None,
            body: Body::Opaque,
            exact: None,
        }
    }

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
        Self::universal(kind.tag(), Body::Basic(kind, Agreement::STANDARD))
    }

    /// Explicit GeneralString agreement, never inferred from the message.
    pub const fn general_string(profile: GeneralStringProfile) -> Self {
        Self::universal(
            27,
            Body::Basic(BasicType::GeneralString, Agreement::general(profile)),
        )
    }

    /// Explicit VideotexString agreement and replay limit.
    pub const fn videotex_string(profile: VideotexStringProfile<'s>) -> Self {
        Self::universal(
            21,
            Body::Basic(BasicType::VideotexString, Agreement::videotex(profile)),
        )
    }

    /// Require exactly this agreed sequence of ISO 2022 ACS announcers
    /// at the start of a registered string (X.690 §8.23.5.4). Each is ESC,
    /// SPACE, final byte. Without this call, announcers are forbidden.
    ///
    /// Supports the eight-bit facilities A–I, K, P, R–W and Z–backslash
    /// of ECMA-35 Table 7. Seven-bit codes, reserved facilities, and the
    /// separately predefined ECMA-43 environments are not selected here.
    /// A prefix may accompany a GeneralString or Videotex agreement.
    /// Within each shift family, listing any facilities restricts use to
    /// those listed (P, R–W for locks; Z and `[` for single shifts). With no
    /// list, layout and repertoire rules still apply. A restricts designations
    /// to G0. E and K do not request conversion to a seven-bit code.
    pub fn with_announcers(mut self, prefix: &'s [u8]) -> Result<Self, Error> {
        let Body::Basic(kind, profile) = &mut self.body else {
            return Err(Error::Schema);
        };
        profile.announce(*kind, prefix)?;
        Ok(self)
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

    /// A named bit list with positions below `width`. BER may append or
    /// omit zero bits. A set bit outside the declared width is an error.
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

    /// Disjoint alternatives. The constructed bit never distinguishes two tags.
    pub fn choice(options: &'s [Self]) -> Result<Self, Error> {
        if options.is_empty() {
            return Err(Error::Schema);
        }
        for (i, s) in options.iter().enumerate() {
            let tag = s.tag.ok_or(Error::Schema)?;
            if options.iter().take(i).any(|p| p.tag == Some(tag)) {
                return Err(Error::Schema);
            }
        }
        Ok(Self {
            tag: None,
            body: Body::Choice(options),
            exact: None,
        })
    }

    /// Like [Self::choice], but preserve an unknown tag as an opaque node
    /// with no choice index. A known tag always requires its declared form.
    pub fn choice_extensible(options: &'s [Self]) -> Result<Self, Error> {
        Self::choice(options)?;
        Ok(Self {
            tag: None,
            body: Body::ExtensibleChoice(options),
            exact: None,
        })
    }

    fn wildcard(self) -> bool {
        matches!(self.body, Body::Opaque | Body::ExtensibleChoice(_))
    }

    fn alternatives(&self) -> &[Self] {
        match self.body {
            Body::Opaque => &[],
            Body::Choice(options) | Body::ExtensibleChoice(options) => options,
            _ => core::slice::from_ref(self),
        }
    }
    fn overlaps(&self, other: &Self) -> bool {
        self.wildcard()
            || other.wildcard()
            || self
                .alternatives()
                .iter()
                .any(|a| other.alternatives().iter().any(|b| a.tag == b.tag))
    }

    /// Ordered components. Consecutive skippable fields and their next
    /// required field must be distinguishable without trial decoding.
    pub fn sequence(fields: &'s [Field<'s>]) -> Result<Self, Error> {
        Self::fields(fields, false)
    }
    /// Unordered components with disjoint effective tags.
    pub fn set(fields: &'s [Field<'s>]) -> Result<Self, Error> {
        Self::fields(fields, true)
    }

    /// SEQUENCE with a single trailing extension region. Declare known
    /// additions in order after the root. Older senders can omit additions,
    /// so each must be [Field::optional] or [Field::defaulted]. A required
    /// addition returns [Error::Schema]. Check version-specific presence
    /// after decoding. Unknown trailing TLVs are opaque. All known tags
    /// must be disjoint; use explicit wrappers for wildcards.
    pub fn sequence_extensible(
        root: &'s [Field<'s>],
        additions: &'s [Field<'s>],
    ) -> Result<Self, Error> {
        Self::extensions(root, additions, false)
    }

    /// Like [Self::sequence_extensible] but unordered. Additions must be
    /// optional or defaulted. Unknown tags may occur anywhere, at most
    /// once per class and tag number.
    pub fn set_extensible(
        root: &'s [Field<'s>],
        additions: &'s [Field<'s>],
    ) -> Result<Self, Error> {
        Self::extensions(root, additions, true)
    }

    fn extensions(
        root: &'s [Field<'s>],
        additions: &'s [Field<'s>],
        set: bool,
    ) -> Result<Self, Error> {
        // X.680 §6: absence of an expected addition is not a decoding error.
        if additions.iter().any(|field| field.required_field()) {
            return Err(Error::Schema);
        }
        let fields = root.iter().chain(additions);
        for (i, f) in fields.clone().enumerate() {
            if f.schema.wildcard() || fields.clone().take(i).any(|p| p.schema.overlaps(&f.schema)) {
                return Err(Error::Schema);
            }
        }
        Ok(Self::universal(
            if set { 17 } else { 16 },
            Body::Extensions(root, additions, set),
        ))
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
    /// Homogeneous collection, in any received order, including duplicates.
    pub fn set_of(&'s self, min: usize, max: usize) -> Result<Self, Error> {
        self.collection(min, max, 17)
    }
    fn collection(&'s self, min: usize, max: usize, tag: u64) -> Result<Self, Error> {
        if min > max {
            return Err(Error::Schema);
        }
        Ok(Self::universal(tag, Body::Of(self, min, max)))
    }

    fn scalar(self) -> Option<(BasicType, Agreement<'s>)> {
        match self.body {
            Body::Basic(kind, profile) => Some((kind, profile)),
            Body::Enumeration(_) => Some((BasicType::Enumerated, Agreement::STANDARD)),
            Body::NamedBits(_) => Some((BasicType::BitString, Agreement::STANDARD)),
            _ => None,
        }
    }

    fn check_constraints(
        self,
        data: &[u8],
        unused: u8,
        limits: &mut DecodeLimits,
        #[cfg(feature = "secret-output")] binary_only: bool,
    ) -> Result<(), Error> {
        #[cfg(feature = "secret-output")]
        if binary_only && (self.exact.is_some() || matches!(self.body, Body::Enumeration(_))) {
            return secret::constraints(self, data, limits);
        }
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
                let bits = crate::Bits {
                    bytes: data,
                    unused,
                }
                .named();
                if bits.len_bits()? > width {
                    return Err(Error::Constraint);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn select(
        self,
        tag: Tag,
        limits: &mut DecodeLimits,
    ) -> Result<Option<(Self, Option<usize>)>, Error> {
        for (i, &s) in self.alternatives().iter().enumerate() {
            limits.charge(1)?;
            if s.tag == Some((tag.class(), tag.number())) {
                if let Some((kind, _)) = s.scalar() {
                    if tag.is_constructed() && kind.fragment().is_none() {
                        return Err(Error::Tag);
                    }
                } else if !tag.is_constructed() {
                    return Err(Error::Tag);
                }
                return Ok(Some((s, self.tag.is_none().then_some(i))));
            }
        }
        if self.wildcard() {
            limits.charge(1)?;
            return Ok(Some((Self::opaque(), None)));
        }
        Ok(None)
    }
}
