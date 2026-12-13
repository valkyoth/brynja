//! Guarded BER output for binary structures (`secret-output`).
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
//! Named-bit validation scans trailing zeroes and can reveal the last
//! set bit. INTEGER normalization inspects leading sign or zero octets;
//! its timing and output length can reveal the value's significant width.
//!
//! This profile is **not constant time**. Tags, lengths, structure, segment
//! boundaries, unused-bit counts, constraints, validation results and timing
//! must be safe to disclose. It does not erase caller copies, forgotten
//! owners, registers, compiler temporaries, spills or OS storage. Aborts and
//! power loss are not recoverable unwind.
//!
//! ```
//! use brynja_core::SecretRegionInitialization;
//! use brynja_encoding_ber::{BasicType, BerLimits, DecodeLimits};
//! use brynja_encoding_ber::schema::{Schema, secret::{Destination, Input}};
//! let limits = DecodeLimits {
//!     framing: BerLimits { input_bytes: 4, depth: 0, nodes: 1, work: 5 },
//!     value_bytes: 2, work: 4,
//! };
//! let mut source = [0; 2];
//! let mut init = SecretRegionInitialization::begin(&mut source).unwrap();
//! init.write(&[7, 9]).unwrap(); // example data
//! let payload = init.finish().unwrap();
//! let mut out = [0; 4];
//! let value = Destination::new(&mut out).unwrap().encode::<0, 1>(
//!     Schema::basic(BasicType::OctetString), Input::Primitive(&payload),
//!     limits, &mut [],
//! ).unwrap();
//! let next = value.into_region();
//! assert_eq!(next.expose(), &[4, 2, 7, 9]);
//! drop(next);
//! assert_eq!(out, [0; 4]);
//! ```

use super::{Body, Document, Schema, Slot, write};
use crate::{BasicType, DecodeError, DecodeLimits, EncodeError as Error, LengthForm};
use brynja_core::{
    Choice, ConstantTimeEq, OwnedSecretRegion, SecretRegionInitialization, clear_owned_region,
};

/// Upper bound for the stack-backed `NODES` parameter, not a recommended
/// stack size. Use the smallest capacity your schema requires. See
/// [Destination::encode] for the storage cost.
pub const MAX_NODES: usize = 256;

/// One complete BER encoding. No implicit exposure, cloning or formatting.
///
/// ```compile_fail,E0599
/// use brynja_encoding_ber::schema::secret::Encoded;
/// fn duplicate(value: Encoded<'_>) { let _ = value.clone(); }
/// ```
/// ```compile_fail,E0277
/// use brynja_encoding_ber::schema::secret::Encoded;
/// fn log(value: Encoded<'_>) { println!("{value:?}"); }
/// ```
/// ```compile_fail,E0308
/// use brynja_encoding_ber::{schema::secret::Encoded, stream::Sink};
/// fn send(value: Encoded<'_>, sink: &mut dyn Sink) { sink.write(&value); }
/// ```
/// ```compile_fail,E0308
/// use brynja_encoding_ber::schema::{Child, secret::Encoded};
/// fn send(value: Encoded<'_>) { let _ = Child::item(&value); }
/// ```
#[must_use = "dropping this owner clears the BER output"]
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
pub struct Child<'a>(write::Child<'a>);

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
    /// Complete child TLVs in the desired order. No sorting or omission.
    Children(LengthForm, &'a [Child<'a>]),
    /// Complete encoded BIT STRING or OCTET STRING fragments.
    Segments(LengthForm, &'a [&'a Encoded<'a>]),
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

    /// Measure the exact destination length without exposing the payload.
    /// As with [Schema::encoded_len], this checks layout only. The binary
    /// profile and contents are checked by [Destination::encode]. The
    /// [MAX_NODES] compile-time bound applies to this operation too.
    pub fn encoded_len<const STACK: usize, const NODES: usize>(
        &self,
        schema: Schema<'_>,
        limits: DecodeLimits,
    ) -> Result<usize, Error> {
        self.visit::<NODES, _>(|input| schema.encoded_len::<STACK>(input, limits))
    }

    fn visit<const NODES: usize, R>(
        &self,
        use_input: impl FnOnce(write::Input<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        const {
            assert!(
                NODES <= MAX_NODES,
                "guarded BER exceeds the stack-backed node ceiling"
            )
        };
        match *self {
            Self::Primitive(region) => use_input(write::Input::Primitive(region.expose())),
            Self::Empty => use_input(write::Input::Primitive(&[])),
            Self::Selected(child) => use_input(write::Input::Selected(child.0.expose())),
            Self::Children(form, children) => {
                let mut slots = [write::Child::item(&[]); NODES];
                let items = slots.get_mut(..children.len()).ok_or(Error::Workspace)?;
                for (slot, child) in items.iter_mut().zip(children) {
                    *slot = child.0;
                }
                use_input(write::Input::Children(form, items))
            }
            Self::Segments(form, parts) => {
                let mut slots = [write::Segment::Encoded(&[]); NODES];
                let items = slots.get_mut(..parts.len()).ok_or(Error::Workspace)?;
                for (slot, part) in items.iter_mut().zip(parts) {
                    *slot = write::Segment::Encoded(part.0.expose());
                }
                use_input(write::Input::Segments(form, items))
            }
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
/// use brynja_encoding_ber::schema::{Schema, secret::{Destination, Input}};
/// use brynja_encoding_ber::DecodeLimits;
/// fn twice(d: Destination<'_>, s: Schema<'_>, l: DecodeLimits) {
///     let _ = d.encode::<1, 1>(s, Input::Empty, l, &mut []);
///     let _ = d.encode::<1, 1>(s, Input::Empty, l, &mut []);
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

    /// Write and validate exactly one message. Admits BOOLEAN, INTEGER,
    /// ENUMERATED, BIT STRING, OCTET STRING, NULL, OBJECT IDENTIFIER and
    /// RELATIVE-OID leaves and their constrained forms. Rejects opaque nodes,
    /// including unknown extensions, and all other selected leaves.
    ///
    /// `STACK` covers the framing depth. `NODES` bounds stack storage for
    /// logical nodes and for immediate child or fragment descriptors. The
    /// caller's workspace must fit all joined data, excluding bit counts;
    /// use an empty slice without constructed strings. The entire workspace
    /// is cleared even on an early size error.
    ///
    /// Both sizing and encoding reject `NODES > 256` at compile time. Budget
    /// per node for one [Slot], one [super::Child] and one [super::Segment]
    /// (the last two are alternative branches). Add room for `STACK` reader
    /// levels, other locals and compiler temporaries. Check the target stack
    /// separately: overflow can abort without running any clearing guards.
    ///
    /// ```compile_fail,E0080
    /// use brynja_encoding_ber::{DecodeLimits, schema::{Schema, secret::Input}};
    /// fn too_large(schema: Schema<'_>, limits: DecodeLimits) {
    ///     let _ = Input::Empty.encoded_len::<1, 257>(schema, limits);
    /// }
    /// # fn main() { let _ = std::hint::black_box(too_large as fn(_, _)); }
    /// ```
    pub fn encode<const STACK: usize, const NODES: usize>(
        mut self,
        schema: Schema<'_>,
        input: Input<'_>,
        limits: DecodeLimits,
        scratch: &mut [u8],
    ) -> Result<Encoded<'a>, Error> {
        let mut workspace = Workspace(scratch);
        workspace.clear();
        input.visit::<NODES, _>(|input| {
            let plan = write::Plan::<STACK>::new(schema, input, limits)?;
            if self.capacity != plan.len() {
                return Err(Error::DestinationLength);
            }
            plan.emit(|bytes| self.init.write(bytes).map_err(|_| Error::Workspace))?;
            let region = self.init.finish().map_err(|_| Error::DestinationLength)?;
            let mut slots = [Slot::EMPTY; NODES];
            let doc =
                schema.check_binary::<STACK>(region.expose(), limits, &mut slots, workspace.0)?;
            input.check_children(&doc)?;
            Ok(Encoded(region))
        })
    }
}

struct Workspace<'a>(&'a mut [u8]);

impl Workspace<'_> {
    fn clear(&mut self) {
        if !self.0.is_empty() {
            let _completion = clear_owned_region(self.0);
        }
    }
}

impl Drop for Workspace<'_> {
    fn drop(&mut self) {
        self.clear();
    }
}

// Lengths and schema choices are public. Don't branch on a matching byte
// prefix or the position of a match in the enumeration.
fn equal(data: &[u8], expected: &[u8]) -> Choice {
    if data.len() != expected.len() {
        return Choice::FALSE;
    }
    data.iter()
        .zip(expected)
        .fold(Choice::TRUE, |same, (a, b)| same.and(a.ct_eq(b)))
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
        let mut workspace = Workspace(&mut scratch);
        workspace.clear();
        destination
            .init
            .write(&[0x24, 0x80, 4, 2, 1, 2])
            .map_err(|_| Error::Workspace)?;
        workspace.0.fill(0xab);
        std::panic::resume_unwind(std::boxed::Box::new(()))
    }));
    assert!(unwind.is_err());
    assert_eq!(output, [0; 8]);
    assert_eq!(scratch, [0; 4]);
}

// Invoked for the selected schema at each logical node, before consulting
// its value codec. A known tag never licenses an opaque extension.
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
        | Body::Extensions(..)
        | Body::Open(..)
        | Body::Explicit(_)
        | Body::Identified(_) => Ok(()),
        _ => Err(DecodeError::Schema),
    }
}
