//! Explicit ceilings for a single document and precise framing failures.

/// Per-reader limits. Set all four explicitly. Zero is a real ceiling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BerLimits {
    /// Maximum total octets, including headers and end-of-contents.
    pub input_bytes: usize,
    /// Simultaneously open constructed values; zero permits only a primitive.
    pub depth: usize,
    /// Number of elements, including the root, excluding end-of-contents.
    pub nodes: usize,
    /// One unit per octet plus one per node. Closing a frame is covered by its node.
    pub work: usize,
}

/// Resource which prevented further progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BerLimit {
    /// Maximum total octets.
    InputBytes,
    /// Constructed nesting.
    Depth,
    /// Total number of elements.
    Nodes,
    /// Total work.
    Work,
    /// A tag number cannot be represented in u64.
    TagNumber,
    /// A decoded length or absolute end cannot be represented in usize.
    Length,
}

/// Framing failures contain no input. A failed reader cannot be resumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BerError {
    /// Requested depth exceeds the const stack capacity.
    StackTooSmall,
    /// End of input before exactly one root was complete.
    Incomplete,
    /// A resource ceiling, not a syntax judgment.
    Limit(BerLimit),
    /// High-tag form with a leading zero group or a number below 31.
    NonMinimalTag,
    /// The length octet 0xff is reserved.
    ReservedLength,
    /// Only constructed values may use indefinite length.
    IndefinitePrimitive,
    /// Universal zero outside an indefinite frame, or anything but 00 00.
    EndOfContents,
    /// A child or terminator would cross a definite parent boundary.
    Boundary,
    /// More input after the root.
    TrailingData,
}

impl core::fmt::Display for BerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::StackTooSmall => "BER depth exceeds stack capacity",
            Self::Incomplete => "incomplete BER frame",
            Self::Limit(BerLimit::InputBytes) => "BER input byte limit exceeded",
            Self::Limit(BerLimit::Depth) => "BER depth limit exceeded",
            Self::Limit(BerLimit::Nodes) => "BER node limit exceeded",
            Self::Limit(BerLimit::Work) => "BER work limit exceeded",
            Self::Limit(BerLimit::TagNumber) => "BER tag number exceeds u64",
            Self::Limit(BerLimit::Length) => "BER length or offset exceeds usize",
            Self::NonMinimalTag => "non-minimal BER high tag",
            Self::ReservedLength => "reserved BER length octet",
            Self::IndefinitePrimitive => "indefinite length on a primitive BER value",
            Self::EndOfContents => "invalid BER end-of-contents",
            Self::Boundary => "BER child crosses a definite boundary",
            Self::TrailingData => "trailing data after BER frame",
        })
    }
}

impl core::error::Error for BerError {}

/// Per-document limits for typed decoding, in addition to the supplied buffers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeLimits {
    /// Bounds for the existing framing reader, including all fragments and EOCs.
    pub framing: BerLimits,
    /// Maximum octets in each logical value, after joining fragments. For BIT
    /// STRING this counts data octets only, not unused-bit count octets.
    pub value_bytes: usize,
    /// Additional work for schema matching, fragment assembly and validation.
    /// See [`crate::schema`] for the charging rules. Zero is a real ceiling.
    pub work: usize,
}

impl DecodeLimits {
    pub(crate) fn charge(&mut self, n: usize) -> Result<(), DecodeError> {
        self.work = self.work.checked_sub(n).ok_or(DecodeError::Work)?;
        Ok(())
    }
}

/// A typed decode or descriptor error. No input bytes are included.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DecodeError {
    /// A framing failure, including truncation or a framing limit.
    Framing(BerError),
    /// Invalid or ambiguous schema, constant or open type binding.
    Schema,
    /// Unexpected tag or prohibited primitive/constructed form.
    Tag,
    /// Missing, duplicate or unrecognized field, or invalid cardinality.
    Membership,
    /// A selected scalar or string has invalid contents.
    Contents,
    /// Registration or agreement outside the selected character profile.
    Repertoire,
    /// A fragment has the wrong type or a nonfinal segment ends mid-octet.
    Fragment,
    /// Value does not satisfy the selected constraint.
    Constraint,
    /// Logical value exceeds the configured per-value bound.
    ValueLimit,
    /// Insufficient typed work or character replay allowance.
    Work,
    /// Too few schema slots, retained input octets or string assembly bytes.
    Workspace,
    /// A validated number is too wide for a requested machine conversion.
    Range,
}

impl From<BerError> for DecodeError {
    fn from(error: BerError) -> Self {
        Self::Framing(error)
    }
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(out, "BER decode: {self:?}")
    }
}

impl core::error::Error for DecodeError {}
