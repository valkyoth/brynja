//! Trusted discriminators only. A matching wire tag is not a type registry.
use super::{BasicType, Body, Error, Field, Schema, number};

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
/// use brynja_encoding_ber::schema::OpenPair;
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

impl<'s> Schema<'s> {
    /// A SEQUENCE containing a discriminator followed by its bound value.
    /// Check every key against the numeric or OID discriminator schema at
    /// construction. Match the first child's validated contents exactly at
    /// decode time. Unknown keys fail even if the second field is absent.
    /// Use [Self::opaque] in an individual entry for framing-only retention.
    pub fn bind_open_table(
        discriminator: &'s Self,
        entries: &'s [(&'s [u8], Bound<'s>)],
    ) -> Result<Self, Error> {
        if entries.is_empty() {
            return Err(Error::Schema);
        }
        for (i, (key, _)) in entries.iter().enumerate() {
            discriminator.exact_contents(key)?;
            if entries.iter().take(i).any(|(other, _)| other == key) {
                return Err(Error::Schema);
            }
        }
        Ok(Self::universal(16, Body::Open(discriminator, entries)))
    }

    /// Constrain a numeric or OID discriminator. Only types with a unique
    /// contents encoding may be used. Non-minimal BER *lengths* remain legal.
    pub fn exact_contents(mut self, bytes: &'s [u8]) -> Result<Self, Error> {
        if self.exact.is_some() {
            return Err(Error::Schema);
        }
        let valid = match self.body {
            Body::Enumeration(allowed) => allowed.contains(&bytes),
            Body::Basic(BasicType::Integer | BasicType::Enumerated, _) => {
                number::minimal_integer(bytes)
            }
            Body::Basic(BasicType::ObjectIdentifier | BasicType::RelativeOid, _) => {
                number::validate_groups_unbounded(bytes).is_ok()
            }
            _ => false,
        };
        if !valid {
            return Err(Error::Schema);
        }
        self.exact = Some(bytes);
        Ok(self)
    }

    /// Bind one trusted selector to an open field. Look up exactly one
    /// match without inspecting the incoming value. Check the discriminator
    /// again on the wire, in the same SEQUENCE as the selected value.
    pub fn bind_open_pair(
        discriminator: Self,
        selector: &'s [u8],
        entries: &[(&[u8], Bound<'s>)],
    ) -> Result<OpenPair<'s>, Error> {
        let mut choices = entries.iter().filter(|(id, _)| *id == selector);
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
}
