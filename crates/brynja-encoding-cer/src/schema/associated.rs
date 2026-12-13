//! Associated types from X.680 §§36.5, 44.5 and X.690 §§8.16–18, 8.24.
use super::{Agreement, Body, Error, Field, Schema, number};
use crate::{BasicType, TagClass};

const fn context(number: u64, body: Body<'static>) -> Schema<'static> {
    Schema {
        tag: Some((TagClass::ContextSpecific, number)),
        body,
        exact: None,
    }
}
const fn primary(number: u64, kind: BasicType) -> Schema<'static> {
    context(number, Body::Basic(kind, Agreement::Standard))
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
    body: Body::Choice(
        &[
            context(0, Body::Fields(&SYNTAXES, false)),
            primary(1, BasicType::ObjectIdentifier),
            primary(2, BasicType::Integer),
            context(3, Body::Fields(&NEGOTIATION, false)),
            primary(4, BasicType::ObjectIdentifier),
            primary(5, BasicType::Null),
        ],
        1,
        (2, 0),
    ),
};
const EMBEDDED: [Field<'static>; 2] = [
    Field::required(context(0, Body::Explicit(&IDENTIFICATION))),
    Field::required(primary(2, BasicType::OctetString)),
];

impl Schema<'static> {
    /// EMBEDDED PDV, tag 11. Checks syntax only. Use
    /// [`Identification::embedded_pdv`] to require a specific identification.
    /// Field 0 is the wrapped identification,
    /// field 1 the transfer octets. No interpretation of the transfer syntax.
    pub const EMBEDDED_PDV: Self = Self::universal(11, Body::Fields(&EMBEDDED, false));
    /// Unrestricted CHARACTER STRING, tag 29. To constrain the syntax
    /// use [`Identification::character_string`].
    /// Same field positions as
    /// [Self::EMBEDDED_PDV]. The octets are not validated as Unicode.
    pub const CHARACTER_STRING: Self = Self::universal(29, Body::Fields(&EMBEDDED, false));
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
                *fields.get_mut(len).ok_or(Error::Schema)? =
                    Field::required(Schema::basic(kind).exact_contents(contents)?);
                len = len.checked_add(1).ok_or(Error::Schema)?;
            }
        }
        if descriptor {
            *fields.get_mut(len).ok_or(Error::Schema)? =
                Field::optional(Schema::basic(BasicType::ObjectDescriptor));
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
        Ok(Schema::universal(8, Body::Fields(fields, false)))
    }
}

pub(super) const fn embedded_fields() -> &'static [Field<'static>] {
    &EMBEDDED
}

/// A trusted identification constraint. The caller manages syntax negotiation,
/// the context set and the interpretation of the resulting transfer bytes.
/// OIDs and INTEGERs here use contents only, without tag or length.
#[derive(Clone, Copy)]
pub enum Identification<'s> {
    /// Abstract and transfer syntax OIDs, in that order.
    Syntaxes(&'s [u8], &'s [u8]),
    /// A single syntax OID.
    Syntax(&'s [u8]),
    /// Negotiated OSI context INTEGER.
    PresentationContext(&'s [u8]),
    /// OSI context INTEGER and transfer syntax OID.
    Negotiation(&'s [u8], &'s [u8]),
    /// Transfer syntax OID with fixed abstract type.
    TransferSyntax(&'s [u8]),
    /// Application-fixed type and transfer syntax.
    Fixed,
}

impl<'s> Identification<'s> {
    /// Require exactly this identification for an EMBEDDED PDV.
    pub fn embedded_pdv(self) -> Result<Schema<'s>, Error> {
        self.bind(11)
    }

    /// Require exactly this identification for an unrestricted CHARACTER STRING.
    pub fn character_string(self) -> Result<Schema<'s>, Error> {
        self.bind(29)
    }

    fn bind(self, tag: u64) -> Result<Schema<'s>, Error> {
        let oid = |v| number::validate_groups_unbounded(v).is_ok();
        let valid = match self {
            Self::Syntaxes(a, t) => oid(a) && oid(t),
            Self::Syntax(o) | Self::TransferSyntax(o) => oid(o),
            Self::PresentationContext(n) => number::minimal_integer(n),
            Self::Negotiation(n, t) => number::minimal_integer(n) && oid(t),
            Self::Fixed => true,
        };
        if !valid {
            return Err(Error::Schema);
        }
        Ok(Schema::universal(tag, Body::Identified(self)))
    }

    // The identification CHOICE follows its explicit wrapper. A pair
    // has two primitive children; every other alternative is primitive.
    pub(super) fn expected(self) -> (usize, Option<&'s [u8]>, Option<&'s [u8]>) {
        match self {
            Self::Syntaxes(a, t) => (0, Some(a), Some(t)),
            Self::Syntax(o) => (1, Some(o), None),
            Self::PresentationContext(n) => (2, Some(n), None),
            Self::Negotiation(n, t) => (3, Some(n), Some(t)),
            Self::TransferSyntax(o) => (4, Some(o), None),
            Self::Fixed => (5, None, None),
        }
    }
}
