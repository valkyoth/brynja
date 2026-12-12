//! Caller-defined schemas for bounded, public DER values.
//!
//! Build descriptors from trusted application data, not from received tags.
//! Construction checks ambiguous alternatives once. A single iterative walk
//! then checks the input against that schema. No inferred text repertoire,
//! automatic open-type lookup, certificate validation or signature checking.
//!
//! # One SEQUENCE with a restricted text field
//!
//! ```
//! use brynja_encoding_der::{BasicType, CharacterStringKind, DerLimits};
//! use brynja_encoding_der::schema::{Child, Error, Field, Input, Limits, Schema, Slot};
//! # fn example() -> Result<(), Error> {
//! let der = DerLimits::builder().input_bytes(128).unwrap().depth(4).unwrap()
//!     .nodes(16).unwrap().children(8).unwrap().identifier_octets(6).unwrap()
//!     .length_octets(2).unwrap().value_bytes(120).unwrap().work(1024).unwrap()
//!     .build().unwrap();
//! let limits = Limits { der, work: 1024 };
//! let names = [
//!     Schema::primitive(BasicType::CharacterString(CharacterStringKind::Utf8)),
//!     Schema::primitive(BasicType::CharacterString(CharacterStringKind::Printable)),
//! ];
//! let fields = [Field::required(Schema::choice(&names)?)];
//! let record = Schema::sequence(&fields)?;
//! let mut slots = [Slot::EMPTY; 2];
//! let wire = b"\x30\x05\x0c\x03Ada";
//! let doc = record.decode_exact::<4>(wire, limits, &mut slots)?;
//! assert_eq!(doc.node(1).unwrap().choice(), Some(0));
//! assert_eq!(doc.encoded(), wire);
//!
//! let mut stage = [0; 128];
//! let mut children = [Child::field(0, b"\x0c\x03Ada")];
//! let plan = record.prepare::<4>(Input::Children(&mut children), limits,
//!                                &mut stage, &mut slots)?;
//! let mut out = [0; 7];
//! plan.write_exact(&mut out)?;
//! assert_eq!(&out, wire);
//! # Ok(()) }
//! # example().unwrap();
//! ```
//!
//! Use a separate [Slot] per encoded node, including the root. The traversal
//! stack is sized by the const parameter; it must cover the configured depth.
//! Storage grows with `STACK` even on shallow inputs. On small targets use
//! [Schema::traversal_storage] to size the two traversal structures; allow
//! additional space for call frames, primitive codecs and caller-owned buffers.
//! Fields and alternatives are trusted and checked for ambiguity at construction
//! (pairwise comparisons). Construction, including validation of constants,
//! is outside the document work budget. Bound descriptor sizes separately
//! and reuse them across documents. Every call to prepare
//! or decode starts a new budget. Bound repeated calls when assembling subtrees.
//! Staging, slots and child order may change on failure; only [Document::write_exact]
//! commits to a final destination. These buffers are for public data only.
use crate::{
    BasicError, BasicType, DerError, DerLimits, DerWriteError, GeneralStringProfile, Tag, TagClass,
    VideotexStringProfile,
};

mod associated;
mod read;
#[cfg(feature = "secret-output")]
pub mod secret;
mod write;
pub use associated::{External, ExternalEncoding};
pub use read::{Document, Node, Slot};
pub use write::{Child, Input};
#[cfg(test)]
mod tests;

/// Schema construction, validation or staging failure. Never contains input data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Invalid descriptor, ambiguous effective tags or unbound type.
    Schema,
    /// Unexpected class, number or primitive/constructed form.
    Tag,
    /// Missing, repeated or unexpected component, or invalid cardinality.
    Membership,
    /// A DEFAULT component was transmitted with its default encoding.
    DefaultPresent,
    /// Noncanonical SET or SET OF order.
    Ordering,
    /// An exact contents constraint was not met.
    Constraint,
    /// The caller's node slots or staging bytes ran out.
    Workspace,
    /// The separate schema processing limit was reached.
    Work,
    /// Input framing or DER traversal limit.
    Framing(DerError),
    /// Rejected by the selected primitive codec.
    Value(BasicError),
    /// Failure measuring or emitting the frame.
    Write(DerWriteError),
}
impl From<DerError> for Error {
    fn from(e: DerError) -> Self {
        Self::Framing(e)
    }
}
impl From<DerWriteError> for Error {
    fn from(e: DerWriteError) -> Self {
        Self::Write(e)
    }
}
impl From<BasicError> for Error {
    fn from(e: BasicError) -> Self {
        Self::Value(e)
    }
}

/// Per-operation limits. The reader retains its independent DER framing limits.
/// Schema work counts descriptor visits, contents bytes, and ordering and
/// equality comparisons. For a Videotex value with an IR 108 entry, it also
/// reserves the entire per-value allowance for dictionary loads and replay
/// before decoding. Unused allowance is not refunded. The writer charges staging and
/// sorting against the same allowance as the subsequent validation walk.
#[derive(Clone, Copy)]
pub struct Limits {
    /// Bounds for one complete DER traversal.
    pub der: DerLimits,
    /// Additional work allowed for the schema, not reset at child boundaries.
    pub work: usize,
}
impl Limits {
    fn charge(&mut self, n: usize) -> Result<(), Error> {
        self.work = self.work.checked_sub(n).ok_or(Error::Work)?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Body<'s> {
    Basic(BasicType),
    Enumerated(&'s [&'s [u8]]),
    NamedBits(usize),
    General(GeneralStringProfile),
    Videotex(VideotexStringProfile<'s>),
    Fields(&'s [Field<'s>], bool),
    Of(&'s Schema<'s>, usize, usize, bool),
    Explicit(&'s Schema<'s>),
    Choice(&'s [Schema<'s>]),
}

/// Trusted, borrowed type descriptor. CHOICE alternatives are flat; group a
/// nested CHOICE by an explicit wrapper or flatten its alternatives.
#[derive(Clone, Copy)]
pub struct Schema<'s> {
    tag: Option<Tag>,
    body: Body<'s>,
    exact: Option<&'s [u8]>,
}

/// Value policy for one entry in a [Schema::bind_open_pair] table.
#[derive(Clone, Copy)]
pub enum Bound<'s> {
    /// The value must occur once and match this schema.
    Required(Schema<'s>),
    /// Either omit the value or provide one matching this schema.
    Optional(Schema<'s>),
    /// Only the discriminator is permitted. Even an explicit NULL is rejected.
    Absent,
}

enum PairFields<'s> {
    Identifier([Field<'s>; 1]),
    WithValue([Field<'s>; 2]),
}

/// One bound SEQUENCE. The fields cannot be extracted and recombined.
///
/// ```compile_fail,E0608
/// use brynja_encoding_der::schema::OpenPair;
/// fn split(pair: OpenPair<'_>) {
///     let identifier = pair[0];
/// }
/// ```
pub struct OpenPair<'s>(PairFields<'s>);

impl OpenPair<'_> {
    /// Borrow the entire SEQUENCE. Field 0 is the identifier and field 1,
    /// when allowed, is the value. Nest or tag this schema as one unit.
    pub fn schema(&self) -> Result<Schema<'_>, Error> {
        Schema::sequence(match &self.0 {
            PairFields::Identifier(fields) => fields,
            PairFields::WithValue(fields) => fields,
        })
    }
}

#[derive(Clone, Copy)]
enum Presence<'s> {
    Required,
    Optional,
    Default(&'s [u8]),
}

/// One named component, addressed by its zero-based position in the field list.
#[derive(Clone, Copy)]
pub struct Field<'s> {
    schema: Schema<'s>,
    presence: Presence<'s>,
}
impl<'s> Field<'s> {
    /// A component that must occur exactly once.
    pub const fn required(schema: Schema<'s>) -> Self {
        Self {
            schema,
            presence: Presence::Required,
        }
    }
    /// A component that may be absent.
    pub const fn optional(schema: Schema<'s>) -> Self {
        Self {
            schema,
            presence: Presence::Optional,
        }
    }
    /// Takes the descriptor and exact canonical default from a validated document.
    /// Use only where the schema defines equality by canonical DER encoding.
    pub fn defaulted(document: &Document<'s, 's, '_>) -> Self {
        Self {
            schema: document.schema,
            presence: Presence::Default(document.encoded()),
        }
    }
    fn required_field(self) -> bool {
        matches!(self.presence, Presence::Required)
    }
    fn is_default(self, bytes: &[u8], limits: &mut Limits) -> Result<bool, Error> {
        if let Presence::Default(default) = self.presence {
            limits.charge(default.len().min(bytes.len()))?;
            return Ok(default == bytes);
        }
        Ok(false)
    }
}

fn key(tag: Tag) -> (u8, u64) {
    (
        match tag.class() {
            TagClass::Universal => 0,
            TagClass::Application => 1,
            TagClass::ContextSpecific => 2,
            TagClass::Private => 3,
        },
        tag.number(),
    )
}

// X.690 §11.6. Pad only during comparison, never in the wire encoding.
fn compare(a: &[u8], b: &[u8], limits: &mut Limits) -> Result<core::cmp::Ordering, Error> {
    let len = a.len().max(b.len());
    limits.charge(len)?;
    fn padded(bytes: &[u8], len: usize) -> impl Iterator<Item = u8> + '_ {
        bytes.iter().copied().chain(core::iter::repeat(0)).take(len)
    }
    Ok(padded(a, len).cmp(padded(b, len)))
}

impl<'s> Schema<'s> {
    const fn universal(number: u64, constructed: bool, body: Body<'s>) -> Self {
        Self {
            tag: Some(Tag::new(TagClass::Universal, constructed, number)),
            body,
            exact: None,
        }
    }

    /// One explicitly selected primitive, using its ordinary profile.
    /// [BasicType::BitString] retains significant trailing zeros. For a
    /// NamedBitList use [Self::named_bits] instead. For membership in a
    /// closed ENUMERATED type use [Self::enumerated].
    pub const fn primitive(kind: BasicType) -> Self {
        match kind {
            BasicType::VideotexString => Self::videotex(VideotexStringProfile::new(usize::MAX)),
            _ => Self::universal(kind.tag(), false, Body::Basic(kind)),
        }
    }

    /// Closed ENUMERATED: each declared value is a distinct, minimal
    /// signed integer in contents form, without a tag or length.
    pub fn enumerated(allowed: &'s [&'s [u8]]) -> Result<Self, Error> {
        if allowed.is_empty() {
            return Err(Error::Schema);
        }
        for (index, &bytes) in allowed.iter().enumerate() {
            BasicType::Enumerated.from_contents(bytes, bytes.len())?;
            if allowed.iter().take(index).any(|&prior| prior == bytes) {
                return Err(Error::Schema);
            }
        }
        Ok(Self::universal(10, false, Body::Enumerated(allowed)))
    }

    /// BIT STRING with a named bit list. Enforce DER shortening and an
    /// upper bound on the number of significant bits. The empty value has
    /// contents `[0]`. The application decides which positions are meaningful.
    pub const fn named_bits(max_bits: usize) -> Self {
        Self::universal(3, false, Body::NamedBits(max_bits))
    }
    /// GeneralString with an application-supplied agreement.
    pub const fn general(profile: GeneralStringProfile) -> Self {
        Self::universal(27, false, Body::General(profile))
    }
    /// VideotexString with an application-supplied agreement.
    pub const fn videotex(profile: VideotexStringProfile<'s>) -> Self {
        Self::universal(21, false, Body::Videotex(profile))
    }

    /// Constrain a primitive to these exact contents, for example a
    /// particular object identifier. Checks the constant under this primitive's
    /// profile and constraints now, before any document is processed.
    pub fn exact_contents(mut self, bytes: &'s [u8]) -> Result<Self, Error> {
        if self.exact.is_some() || self.tag.is_none_or(|t| t.is_constructed()) {
            return Err(Error::Schema);
        }
        self.primitive_value(bytes, bytes.len(), |_| Ok(()))?;
        self.exact = Some(bytes);
        Ok(self)
    }

    /// Bind a primitive discriminator to its canonical contents and the
    /// corresponding value policy. The application supplies the selector;
    /// missing or duplicate matching entries are errors.
    ///
    /// ```
    /// use brynja_encoding_der::{BasicType, schema::{Bound, Schema, Error}};
    /// # fn example() -> Result<(), Error> {
    /// let oid = Schema::primitive(BasicType::ObjectIdentifier);
    /// let entries = [
    ///     (&[42][..], Bound::Optional(Schema::primitive(BasicType::Null))),
    ///     (&[43][..], Bound::Absent),
    /// ];
    /// let pair = Schema::bind_open_pair(oid, &[42], &entries)?;
    /// let record = pair.schema()?;
    /// # Ok(()) }
    /// # example().unwrap();
    /// ```
    pub fn bind_open_pair(
        discriminator: Self,
        selector: &'s [u8],
        entries: &[(&[u8], Bound<'s>)],
    ) -> Result<OpenPair<'s>, Error> {
        let mut choices = entries.iter().filter(|(k, _)| *k == selector);
        let (_, bound) = choices.next().ok_or(Error::Schema)?;
        if choices.next().is_some() {
            return Err(Error::Schema);
        }
        let id = Field::required(discriminator.exact_contents(selector)?);
        Ok(OpenPair(match *bound {
            Bound::Required(value) => PairFields::WithValue([id, Field::required(value)]),
            Bound::Optional(value) => PairFields::WithValue([id, Field::optional(value)]),
            Bound::Absent => PairFields::Identifier([id]),
        }))
    }

    /// Replace the identifier, preserving form. An untagged CHOICE needs
    /// explicit tagging; universal numbers are reserved for built-in types.
    pub fn implicit(mut self, class: TagClass, number: u64) -> Result<Self, Error> {
        if class == TagClass::Universal {
            return Err(Error::Schema);
        }
        let base = self.tag.ok_or(Error::Schema)?;
        self.tag = Some(Tag::new(class, base.is_constructed(), number));
        Ok(self)
    }

    /// Wrap exactly one complete value with a constructed identifier.
    pub fn explicit(&'s self, class: TagClass, number: u64) -> Result<Self, Error> {
        if class == TagClass::Universal {
            return Err(Error::Schema);
        }
        Ok(Self {
            tag: Some(Tag::new(class, true, number)),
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
            if options
                .iter()
                .take(i)
                .any(|p| p.tag.map(key) == Some(key(tag)))
            {
                return Err(Error::Schema);
            }
        }
        Ok(Self {
            tag: None,
            body: Body::Choice(options),
            exact: None,
        })
    }

    fn alternatives(&self) -> &[Self] {
        match self.body {
            Body::Choice(options) => options,
            _ => core::slice::from_ref(self),
        }
    }
    fn overlaps(&self, other: &Self) -> bool {
        self.alternatives().iter().any(|a| {
            other
                .alternatives()
                .iter()
                .any(|b| a.tag.map(key) == b.tag.map(key))
        })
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
            true,
            Body::Fields(fields, set),
        ))
    }
    /// Homogeneous ordered collection with inclusive item bounds.
    pub fn sequence_of(&'s self, min: usize, max: usize) -> Result<Self, Error> {
        self.collection(min, max, false)
    }
    /// Homogeneous collection sorted by full child encodings. Duplicates allowed.
    pub fn set_of(&'s self, min: usize, max: usize) -> Result<Self, Error> {
        self.collection(min, max, true)
    }
    fn collection(&'s self, min: usize, max: usize, set: bool) -> Result<Self, Error> {
        if min > max {
            return Err(Error::Schema);
        }
        Ok(Self::universal(
            if set { 17 } else { 16 },
            true,
            Body::Of(self, min, max, set),
        ))
    }
}
