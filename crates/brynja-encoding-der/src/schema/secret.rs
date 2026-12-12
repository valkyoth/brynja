//! DER output for secret-bearing structures (`secret-output`).
//!
//! The only payload buffer is the exact caller destination. Its core guard
//! clears the entire region on entry and on cancellation, error, recoverable
//! unwind or drop. On success ownership moves to [Encoded]. No public
//! [Document] or caller-readable slot array is returned.
//!
//! Tags, lengths, nesting, omission, order and validation results must be
//! public. Sorting and validation may depend on values. This is **not**
//! constant-time serialization. No guarantees for caller copies, registers,
//! compiler spills, forgotten owners, aborts or OS storage.
//!
//! Use a schema only if the caller can disclose DEFAULT equality, SET OF
//! ordering and comparison timing (including common prefixes). Exact contents
//! constraints and ENUMERATED membership also compare values. Use mandatory
//! fields and SEQUENCE OF when omission or ordering must not depend on private
//! data. This does not make validation constant-time.
//!
//! ```
//! use brynja_core::SecretRegionInitialization;
//! use brynja_encoding_der::{BasicType, DerLimits, schema::{Limits, Schema}};
//! use brynja_encoding_der::schema::secret::{Destination, Input};
//! let der = DerLimits::builder().input_bytes(4).unwrap().depth(1).unwrap()
//!     .nodes(1).unwrap().children(1).unwrap().identifier_octets(1).unwrap()
//!     .length_octets(1).unwrap().value_bytes(2).unwrap().work(16).unwrap()
//!     .build().unwrap();
//! let mut source = [0; 2];
//! let mut init = SecretRegionInitialization::begin(&mut source).unwrap();
//! init.write(&[7, 9]).unwrap(); // demonstration bytes only
//! let contents = init.finish().unwrap();
//! let mut out = [0xaa; 4];
//! let value = Destination::new(&mut out).unwrap().encode::<1, 1>(
//!     Schema::primitive(BasicType::OctetString),
//!     Input::Primitive(&contents),
//!     Limits { der, work: 16 },
//! ).unwrap();
//! let region = value.into_region();
//! assert_eq!(region.expose(), &[4, 2, 7, 9]);
//! drop(region);
//! assert_eq!(out, [0; 4]);
//! ```

use super::{Body, Document, Error, Limits, Schema, Slot, write};
use crate::{BasicType, DerWriteError};
use brynja_core::{OwnedSecretRegion, SecretRegionInitialization};

#[cfg(test)]
mod tests;

/// One complete validated encoding. Transfer to another secret owner or
/// let it drop. There is no conversion to a public document or byte slice.
///
/// ```compile_fail,E0599
/// use brynja_encoding_der::schema::secret::Encoded;
/// fn duplicate(value: Encoded<'_>) { let _ = value.clone(); }
/// ```
/// ```compile_fail,E0277
/// use brynja_encoding_der::schema::secret::Encoded;
/// fn log(value: Encoded<'_>) { println!("{value:?}"); }
/// ```
/// ```compile_fail,E0423
/// use brynja_encoding_der::schema::secret::Encoded;
/// fn forge(region: brynja_core::OwnedSecretRegion<'_>) { let _ = Encoded(region); }
/// ```
/// ```compile_fail,E0308
/// use brynja_encoding_der::schema::{Child, secret::Encoded};
/// fn public(value: Encoded<'_>) { let _ = Child::item(&value); }
/// ```
#[must_use = "dropping the owner clears the complete DER encoding"]
pub struct Encoded<'a>(OwnedSecretRegion<'a>);

impl<'a> Encoded<'a> {
    /// Transfer the clearing obligation without copying. The recipient
    /// controls subsequent explicit exposure through the core owner.
    pub fn into_region(self) -> OwnedSecretRegion<'a> {
        self.0
    }
}

/// A borrowed complete child. Sorting copies only references and metadata.
pub struct Child<'a>(write::Child<'a>);

impl<'a> Child<'a> {
    /// Use the declaration index for fields, zero for collections and wrappers.
    pub fn field(index: usize, child: &'a Encoded<'_>) -> Self {
        Self(write::Child::field(index, child.0.expose()))
    }

    /// Include a public, validated field such as an algorithm identifier.
    /// Every emitted leaf must still satisfy [Destination::encode]'s binary
    /// profile. Public string and time fields are rejected too.
    pub fn public(index: usize, child: &Document<'_, 'a, '_>) -> Self {
        Self(write::Child::field(index, child.encoded()))
    }
}

/// Bottom-up input. The source remains owned and cleared by its original owner.
pub enum Input<'a> {
    /// Canonical contents octets, not a TLV.
    Primitive(&'a OwnedSecretRegion<'a>),
    /// Empty contents, including NULL. Core secret regions are never empty.
    Empty,
    /// Complete child TLVs. The caller's order is unchanged.
    Children(&'a [Child<'a>]),
    /// One complete alternative of an untagged CHOICE.
    Choice(&'a Encoded<'a>),
}

/// A fresh, write-only destination. Cannot be cloned or reused.
///
/// ```compile_fail,E0382
/// use brynja_encoding_der::schema::{Limits, Schema, secret::{Destination, Input}};
/// fn again(d: Destination<'_>, s: Schema<'_>, l: Limits) {
///     let _ = d.encode::<1, 1>(s, Input::Empty, l);
///     let _ = d.encode::<1, 1>(s, Input::Empty, l);
/// }
/// ```
#[must_use = "encode a value or drop to cancel"]
pub struct Destination<'a> {
    init: SecretRegionInitialization<'a>,
    capacity: usize,
}

impl<'a> Destination<'a> {
    /// Clear and reserve exactly this nonempty region, including any old value.
    pub fn new(output: &'a mut [u8]) -> Result<Self, Error> {
        let capacity = output.len();
        let init = SecretRegionInitialization::begin(output).map_err(|_| Error::Workspace)?;
        Ok(Self { init, capacity })
    }

    /// Emit one exact-size TLV and validate it before releasing ownership.
    /// `STACK` covers the depth limit; `NODES` bounds both the number of input
    /// children (including omitted defaults) and the total encoded node count.
    /// Both storage bounds are stack allocations; choose modest values.
    ///
    /// Only BOOLEAN, INTEGER, ENUMERATED, BIT STRING, OCTET STRING, NULL,
    /// OBJECT IDENTIFIER and RELATIVE-OID leaves are admitted, including
    /// named bits and constrained enumerations. Other selected leaves fail
    /// with [Error::Schema], even inside implicit tags and CHOICE.
    pub fn encode<const STACK: usize, const NODES: usize>(
        mut self,
        schema: Schema<'_>,
        input: Input<'_>,
        mut limits: Limits,
    ) -> Result<Encoded<'a>, Error> {
        let mut order = [write::Child::item(&[]); NODES];
        let input = match input {
            Input::Primitive(source) => write::Input::Primitive(source.expose()),
            Input::Empty => write::Input::Primitive(&[]),
            Input::Choice(child) => write::Input::Choice(child.0.expose()),
            Input::Children(children) => {
                let items = order.get_mut(..children.len()).ok_or(Error::Workspace)?;
                for (slot, child) in items.iter_mut().zip(children) {
                    *slot = child.0;
                }
                write::Input::Children(items)
            }
        };
        schema.emit::<STACK>(input, &mut limits, self.capacity, |part| {
            self.init.write(part).map_err(|_| Error::Workspace)
        })?;
        let region = self
            .init
            .finish()
            .map_err(|_| DerWriteError::DestinationLength)?;
        let mut slots = [Slot::EMPTY; NODES];
        schema.walk::<STACK>(region.expose(), limits, &mut slots, admit)?;
        Ok(Encoded(region))
    }
}

// Check each actual leaf before invoking the codec. In particular, never
// run a registered-string interpreter against private data.
fn admit(schema: Schema<'_>) -> Result<(), Error> {
    match schema.body {
        Body::Basic(
            BasicType::Boolean
            | BasicType::Integer
            | BasicType::Enumerated
            | BasicType::BitString
            | BasicType::OctetString
            | BasicType::Null
            | BasicType::ObjectIdentifier
            | BasicType::RelativeOid,
        )
        | Body::NamedBits(_)
        | Body::Enumerated(_) => Ok(()),
        _ => Err(Error::Schema),
    }
}
