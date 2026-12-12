//! Associated types from X.680 §§36.5, 44.5 and X.690 §§8.16–18, 8.24.
use super::{Body, Error, Field, Schema};
use crate::{BasicType, Tag, TagClass};

const fn context(number: u64, constructed: bool, body: Body<'static>) -> Schema<'static> {
    Schema {
        tag: Some(Tag::new(TagClass::ContextSpecific, constructed, number)),
        body,
        exact: None,
    }
}
const fn primary(number: u64, kind: BasicType) -> Schema<'static> {
    context(number, false, Body::Basic(kind))
}
const SYNTAXES: [Field<'static>; 2] = [
    Field::required(primary(0, BasicType::ObjectIdentifier)),
    Field::required(primary(1, BasicType::ObjectIdentifier)),
];
const NEGOTIATION: [Field<'static>; 2] = [
    Field::required(primary(0, BasicType::Integer)),
    Field::required(primary(1, BasicType::ObjectIdentifier)),
];
// Automatic tags: identification is a CHOICE so its outer [0] is explicit.
// The absent descriptor reserves index 1. The transfer bytes retain [2].
const IDENTIFICATION: Schema<'static> = Schema {
    tag: None,
    exact: None,
    body: Body::Choice(&[
        context(0, true, Body::Fields(&SYNTAXES, false)),
        primary(1, BasicType::ObjectIdentifier),
        primary(2, BasicType::Integer),
        context(3, true, Body::Fields(&NEGOTIATION, false)),
        primary(4, BasicType::ObjectIdentifier),
        primary(5, BasicType::Null),
    ]),
};
const EMBEDDED: [Field<'static>; 2] = [
    Field::required(context(0, true, Body::Explicit(&IDENTIFICATION))),
    Field::required(primary(2, BasicType::OctetString)),
];

impl Schema<'static> {
    /// EMBEDDED PDV, tag 11. Field 0 is the wrapped identification,
    /// field 1 the transfer octets. No interpretation of the transfer syntax.
    pub const EMBEDDED_PDV: Self = Self::universal(11, true, Body::Fields(&EMBEDDED, false));
    /// Unrestricted CHARACTER STRING, tag 29. Same field positions as
    /// [Self::EMBEDDED_PDV]. The octets are not validated as Unicode.
    pub const CHARACTER_STRING: Self = Self::universal(29, true, Body::Fields(&EMBEDDED, false));
}

/// The transfer form a trusted EXTERNAL description permits.
#[derive(Clone, Copy)]
pub enum ExternalEncoding<'s> {
    /// Explicit `[0]` wrapping exactly one value of the specified type.
    Single(&'s Schema<'s>),
    /// Implicit `[1]` transfer octets; payload semantics are not checked.
    Octets,
    /// Implicit `[2]` transfer bits; checks BIT STRING contents only.
    Bits,
}

/// Caller-held EXTERNAL or INSTANCE OF descriptor. Field indices follow
/// the selected references in order, then the descriptor if allowed,
/// then the required encoding. The caller binds the identified syntax.
pub struct External<'s> {
    fields: [Field<'s>; 4],
    len: usize,
}
impl<'s> External<'s> {
    /// Accept exactly the supplied reference combination. At least one of
    /// direct (OID contents) and indirect (INTEGER contents) is required.
    /// The optional ObjectDescriptor decoder is disabled unless requested.
    pub fn new(
        direct: Option<&'s [u8]>,
        indirect: Option<&'s [u8]>,
        descriptor: bool,
        encoding: ExternalEncoding<'s>,
    ) -> Result<Self, Error> {
        if direct.is_none() && indirect.is_none() {
            return Err(Error::Schema);
        }
        let transfer = match encoding {
            ExternalEncoding::Single(schema) => schema.explicit(TagClass::ContextSpecific, 0)?,
            ExternalEncoding::Octets => primary(1, BasicType::OctetString),
            ExternalEncoding::Bits => primary(2, BasicType::BitString),
        };
        let mut fields = [Field::required(transfer); 4];
        let mut len = 0usize;
        for (reference, kind) in [
            (direct, BasicType::ObjectIdentifier),
            (indirect, BasicType::Integer),
        ] {
            if let Some(contents) = reference {
                kind.from_contents(contents, contents.len())?;
                *fields.get_mut(len).ok_or(Error::Schema)? =
                    Field::required(Schema::primitive(kind).exact_contents(contents)?);
                len = len.checked_add(1).ok_or(Error::Schema)?;
            }
        }
        if descriptor {
            *fields.get_mut(len).ok_or(Error::Schema)? =
                Field::optional(Schema::primitive(BasicType::ObjectDescriptor));
            len = len.checked_add(1).ok_or(Error::Schema)?;
        }
        // The next slot already holds the required transfer field.
        Ok(Self {
            fields,
            len: len.checked_add(1).ok_or(Error::Schema)?,
        })
    }
    /// INSTANCE OF: the type-id and its explicitly bound `[0]` value.
    pub fn instance_of(oid: &'s [u8], bound: &'s Schema<'s>) -> Result<Self, Error> {
        Self::new(Some(oid), None, false, ExternalEncoding::Single(bound))
    }
    /// Borrow this context as a constructed universal tag 8 descriptor.
    pub fn schema(&self) -> Result<Schema<'_>, Error> {
        let fields = self.fields.get(..self.len).ok_or(Error::Schema)?;
        Ok(Schema::universal(8, true, Body::Fields(fields, false)))
    }
}
