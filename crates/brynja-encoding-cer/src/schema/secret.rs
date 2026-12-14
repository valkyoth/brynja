//! Guarded CER output for binary structures (`secret-output`).
//!
//! A [Destination] clears the exact nonempty destination on entry. Only a
//! fully written, schema-checked value becomes [Encoded]. Cancellation,
//! errors, recoverable unwind and dropping the last owner clear its region.
//! Joined-string workspace is cleared on entry to [Destination::encode] and
//! on exit. Inputs stay with their own owners. No public sink, partial document
//! or public slot array is returned.
//!
//! Use [Input::signed_into] or [Input::unsigned_into] for INTEGER contents.
//! Exact constraints process the whole equal-length value; ENUMERATED
//! charges all entries and every same-length candidate, even after a match.
//! Open-type selectors remain public and select a schema by value.
//! Named-bit validation checks the final byte and can reveal the last
//! set bit. INTEGER normalization inspects leading sign or zero octets;
//! its timing and output length can reveal the value's significant width.
//!
//! This profile is **not constant time**. Tags, lengths, structure, segment
//! boundaries, unused-bit counts, sort order, shared prefixes during SET OF
//! comparisons, defaults, constraints and timing
//! must be safe to disclose. It does not erase caller copies, forgotten
//! owners, registers, compiler temporaries, spills or OS storage. Aborts and
//! power loss are not recoverable unwind.
//!
//! ```
//! use brynja_core::SecretRegionInitialization;
//! use brynja_encoding_cer::{BasicType, CerLimits, DecodeLimits};
//! use brynja_encoding_cer::schema::{Schema, secret::{Destination, Input}};
//! let limits = DecodeLimits {
//!     framing: CerLimits { input_bytes: 4, depth: 0, nodes: 1, work: 5 },
//!     value_bytes: 2, work: 4,
//! };
//! let mut source = [0; 2];
//! let mut init = SecretRegionInitialization::begin(&mut source).unwrap();
//! init.write(&[7, 9]).unwrap(); // example data
//! let payload = init.finish().unwrap();
//! let mut out = [0; 4];
//! let value = Destination::new(&mut out).unwrap().encode::<0>(
//!     Schema::basic(BasicType::OctetString), Input::Primitive(&payload),
//!     limits, brynja_encoding_cer::schema::Workspace::from_slots(&mut [brynja_encoding_cer::schema::Slot::EMPTY]),
//! ).unwrap();
//! let next = value.into_region();
//! assert_eq!(next.expose(), &[4, 2, 7, 9]);
//! drop(next);
//! assert_eq!(out, [0; 4]);
//! ```

use super::{Body, Document, Schema, Slot, Workspace, write};
use crate::{BasicType, DecodeError, DecodeLimits, EncodeError as Error};
use brynja_core::{
    Choice, OwnedSecretRegion, SecretRegionInitialization, accumulate_secret_byte_difference,
    clear_owned_region, secret_difference_is_zero,
};

/// One complete CER encoding. No implicit exposure, cloning or formatting.
///
/// ```compile_fail,E0599
/// use brynja_encoding_cer::schema::secret::Encoded;
/// fn duplicate(value: Encoded<'_>) { let _ = value.clone(); }
/// ```
/// ```compile_fail,E0277
/// use brynja_encoding_cer::schema::secret::Encoded;
/// fn log(value: Encoded<'_>) { println!("{value:?}"); }
/// ```
/// ```compile_fail,E0308
/// use brynja_encoding_cer::{schema::secret::Encoded, stream::Sink};
/// fn send(value: Encoded<'_>, sink: &mut dyn Sink) { sink.write(&value); }
/// ```
/// ```compile_fail,E0308
/// use brynja_encoding_cer::schema::{Child, secret::Encoded};
/// fn send(value: Encoded<'_>) { let _ = Child::item(&value); }
/// ```
#[must_use = "dropping this owner clears the CER output"]
pub struct Encoded<'a>(OwnedSecretRegion<'a>);

impl<'a> Encoded<'a> {
    /// Transfer the clearing obligation. Exposing bytes through that owner
    /// is an explicit decision by the caller.
    pub fn into_region(self) -> OwnedSecretRegion<'a> {
        self.0
    }

    /// The public size for planning an enclosing element.
    pub fn encoded_len(&self) -> usize {
        self.0.expose().len()
    }
}

/// A borrowed complete child. No conversion to a public descriptor.
pub struct Child<'a>(pub(super) write::Child<'a>);

impl<'a> Child<'a> {
    /// Component selected by declaration index.
    pub fn field(index: usize, value: &'a Encoded<'_>) -> Self {
        Self(write::Child::field(index, value.0.expose()))
    }

    /// One collection item or the sole child of an explicit tag.
    pub fn item(value: &'a Encoded<'_>) -> Self {
        Self(write::Child::item(value.0.expose()))
    }

    /// Public field, for example an algorithm identifier. Still subject
    /// to the same binary-only validation as a secret child.
    pub fn public_field(index: usize, value: &Document<'_, 'a, '_>) -> Self {
        Self(write::Child::field(index, value.encoded()))
    }

    /// Public item or explicit child, with the same binary-only restriction.
    pub fn public_item(value: &Document<'_, 'a, '_>) -> Self {
        Self(write::Child::item(value.encoded()))
    }
}

/// Private bottom-up inputs. Descriptors borrow, never transfer their sources.
pub enum Input<'a> {
    /// Primitive transfer contents. Include the unused count for BIT STRING.
    Primitive(&'a OwnedSecretRegion<'a>),
    /// Empty contents, such as NULL. Core secret regions are never empty.
    Empty,
    /// Separate data and unused count for a nonempty BIT STRING payload.
    Bits {
        /// Whole data octets; low padding must be zero.
        data: &'a OwnedSecretRegion<'a>,
        /// Number of unused bits in the last byte.
        unused: u8,
    },
    /// Complete children. SET and SET OF order is computed internally.
    Children(&'a [Child<'a>]),
    /// Complete encoding of a declared CHOICE alternative.
    Selected(&'a Encoded<'a>),
}

impl Input<'_> {
    /// Normalize an unsigned big-endian magnitude to minimal positive or
    /// zero INTEGER contents. Allow one extra byte for a possible sign octet.
    /// Pass the returned owner to [Input::Primitive]. The entire workspace
    /// is cleared before use, including on insufficient capacity. Only the
    /// initialized prefix is retained, and it clears on drop.
    ///
    /// Timing and encoded length can reveal the magnitude's byte width.
    pub fn unsigned_into<'a>(
        source: &OwnedSecretRegion<'_>,
        workspace: &'a mut [u8],
    ) -> Result<OwnedSecretRegion<'a>, Error> {
        let (sign, digits) = write::contents::magnitude(source.expose())?;
        integer_into(sign, digits, workspace)
    }

    /// Normalize signed big-endian two's complement to minimal INTEGER
    /// contents. The input length is sufficient workspace. The same
    /// ownership and disclosure rules apply as for [Self::unsigned_into].
    /// Timing and encoded length can reveal the minimal signed byte width.
    pub fn signed_into<'a>(
        source: &OwnedSecretRegion<'_>,
        workspace: &'a mut [u8],
    ) -> Result<OwnedSecretRegion<'a>, Error> {
        integer_into(
            &[],
            write::contents::signed_digits(source.expose())?,
            workspace,
        )
    }

    /// Measure before reserving an exact destination. As with
    /// [Schema::encoded_len], this is sizing, not acceptance.
    pub fn encoded_len<const STACK: usize>(
        &self,
        schema: Schema<'_>,
        limits: DecodeLimits,
    ) -> Result<usize, Error> {
        Ok(write::Plan::new::<STACK>(schema, self.source(), limits)?.len())
    }

    fn source(&self) -> write::Source<'_> {
        use write::Source;
        match *self {
            Self::Primitive(region) => Source::Value(region.expose(), None),
            Self::Empty => Source::Value(&[], None),
            Self::Bits { data, unused } => Source::Value(data.expose(), Some(unused)),
            Self::Children(children) => Source::Children(write::List::Guarded(children)),
            Self::Selected(child) => Source::Selected(child.0.expose()),
        }
    }
}

fn integer_into<'a>(
    sign: &[u8],
    digits: &[u8],
    workspace: &'a mut [u8],
) -> Result<OwnedSecretRegion<'a>, Error> {
    let _cleared = clear_owned_region(workspace).map_err(|_| Error::Workspace)?;
    let len = sign
        .len()
        .checked_add(digits.len())
        .ok_or(Error::Workspace)?;
    let used = workspace.get_mut(..len).ok_or(Error::Workspace)?;
    let mut init = SecretRegionInitialization::begin(used).map_err(|_| Error::Workspace)?;
    if !sign.is_empty() {
        init.write(sign).map_err(|_| Error::Workspace)?;
    }
    init.write(digits).map_err(|_| Error::Workspace)?;
    init.finish().map_err(|_| Error::Workspace)
}

/// Fresh, write-only destination. Dropping it cancels and clears the output.
///
/// ```compile_fail,E0382
/// use brynja_encoding_cer::schema::{Schema, secret::{Destination, Input}};
/// use brynja_encoding_cer::DecodeLimits;
/// fn twice(d: Destination<'_>, s: Schema<'_>, l: DecodeLimits) {
///     let _ = d.encode::<1>(s, Input::Empty, l, brynja_encoding_cer::schema::Workspace::from_slots(&mut []));
///     let _ = d.encode::<1>(s, Input::Empty, l, brynja_encoding_cer::schema::Workspace::from_slots(&mut []));
/// }
/// ```
#[must_use = "encode into this destination or drop it to cancel"]
pub struct Destination<'a> {
    init: SecretRegionInitialization<'a>,
    capacity: usize,
}

impl<'a> Destination<'a> {
    /// Clear and reserve one exact, nonempty output region.
    pub fn new(output: &'a mut [u8]) -> Result<Self, Error> {
        let capacity = output.len();
        let init = SecretRegionInitialization::begin(output).map_err(|_| Error::Workspace)?;
        Ok(Self { init, capacity })
    }

    /// Write one message with binary leaves (BOOLEAN, INTEGER, ENUMERATED,
    /// BIT/OCTET STRING, NULL, OBJECT IDENTIFIER or RELATIVE-OID). The
    /// reader checks the actual chosen leaves before any value is returned.
    /// No text or time validator processes private payloads.
    ///
    /// One caller slot per logical element; the reader's const STACK
    /// only controls depth. Assembled payload scratch is cleared in full
    /// on entry and exit. Public metadata slots and indices are reset too.
    /// If this fails, the whole destination is cleared, not restored.
    pub fn encode<const STACK: usize>(
        mut self,
        schema: Schema<'_>,
        input: Input<'_>,
        limits: DecodeLimits,
        workspace: Workspace<'_>,
    ) -> Result<Encoded<'a>, Error> {
        let mut guard = Guard(workspace);
        guard.clear();
        let plan = write::Plan::new::<STACK>(schema, input.source(), limits)?;
        if self.capacity != plan.len() {
            return Err(Error::DestinationLength);
        }
        let checked = plan.emit(guard.0.order, |bytes| {
            self.init.write(bytes).map_err(|_| Error::Workspace)
        })?;
        let region = self.init.finish().map_err(|_| Error::DestinationLength)?;
        let doc = schema.check_binary::<STACK>(
            region.expose(),
            checked.limits,
            guard.0.slots,
            guard.0.scratch,
        )?;
        checked.children(&doc)?;
        Ok(Encoded(region))
    }
}

struct Guard<'a>(Workspace<'a>);

impl Guard<'_> {
    fn clear(&mut self) {
        if !self.0.scratch.is_empty() {
            let _completion = clear_owned_region(self.0.scratch);
        }
        self.0.order.fill(0);
        self.0.slots.fill(Slot::EMPTY);
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.clear();
    }
}

struct Difference(u8);
impl Drop for Difference {
    fn drop(&mut self) {
        let _completion = clear_owned_region(core::slice::from_mut(&mut self.0));
    }
}

pub(super) fn equal(data: &[u8], expected: &[u8]) -> Choice {
    if data.len() != expected.len() {
        return Choice::FALSE;
    }
    let mut difference = Difference(0);
    for (a, b) in data.iter().zip(expected) {
        accumulate_secret_byte_difference(&mut difference.0, a, b);
    }
    secret_difference_is_zero(&difference.0)
}

pub(super) fn constraints(
    schema: Schema<'_>,
    data: &[u8],
    limits: &mut DecodeLimits,
) -> Result<(), DecodeError> {
    let mut valid = Choice::TRUE;
    if let Some(expected) = schema.exact {
        limits.charge(data.len().min(expected.len()))?;
        valid = equal(data, expected);
    }
    if let Body::Enumeration(allowed) = schema.body {
        let mut found = Choice::FALSE;
        for &candidate in allowed {
            limits.charge(1)?;
            if candidate.len() == data.len() {
                limits.charge(data.len())?;
                found = found.or(equal(data, candidate));
            }
        }
        valid = valid.and(found);
    }
    if valid.expose_public() {
        Ok(())
    } else {
        Err(DecodeError::Constraint)
    }
}

#[cfg(test)]
#[test]
fn partial_initialization_and_join_scratch_clear_on_unwind() {
    extern crate std;
    let mut output = [0x55; 8];
    let mut scratch = [0x55; 4];
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), Error> {
        let mut destination = Destination::new(&mut output)?;
        let mut workspace = Guard(Workspace {
            slots: &mut [],
            scratch: &mut scratch,
            order: &mut [],
        });
        workspace.clear();
        destination
            .init
            .write(&[0x30, 0x80, 4, 2, 1, 2])
            .map_err(|_| Error::Workspace)?;
        workspace.0.scratch.fill(0xab);
        std::panic::resume_unwind(std::boxed::Box::new(()))
    }));
    assert!(unwind.is_err());
    assert_eq!(output, [0; 8]);
    assert_eq!(scratch, [0; 4]);
}

// Invoked for the selected schema at each logical node, before consulting
// its value codec. Selectors remain public.
pub(super) fn admit(schema: Schema<'_>) -> Result<(), DecodeError> {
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
            _,
        )
        | Body::Enumeration(_)
        | Body::NamedBits(_)
        | Body::Fields(..)
        | Body::Of(..)
        | Body::Open(..)
        | Body::Explicit(_)
        | Body::Identified(_) => Ok(()),
        _ => Err(DecodeError::Schema),
    }
}
