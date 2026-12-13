//! Explicit resource ceilings. Zero is a real ceiling, not a sentinel.

/// Framing budgets for one complete input. Fragments count as elements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CerLimits {
    /// All input octets, including headers and EOCs.
    pub input_bytes: usize,
    /// Maximum simultaneously open constructed values. Zero allows a primitive.
    pub depth: usize,
    /// Total elements including the root but excluding EOCs.
    pub nodes: usize,
    /// One unit per octet and one per element.
    pub work: usize,
}

/// Which framing bound was exceeded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CerLimit {
    /// Input octets.
    InputBytes,
    /// Open constructed values.
    Depth,
    /// Total elements.
    Nodes,
    /// Framing work.
    Work,
    /// Tag number exceeds u64.
    TagNumber,
    /// Length or absolute position exceeds usize.
    Length,
}

/// Framing failure. Contains no bytes from the input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CerError {
    /// Requested depth exceeds the supplied stack.
    StackTooSmall,
    /// End of input before exactly one complete frame.
    Incomplete,
    /// A resource or representation limit.
    Limit(CerLimit),
    /// Leading zero tag group or high form below 31.
    NonMinimalTag,
    /// Reserved length octet 0xff.
    ReservedLength,
    /// Redundant length digit or long form below 128.
    NonMinimalLength,
    /// Primitive encodings require definite length.
    IndefinitePrimitive,
    /// Constructed encodings require indefinite length.
    DefiniteConstructed,
    /// Invalid or unexpected terminator.
    EndOfContents,
    /// Additional data after the root.
    TrailingData,
}

impl core::fmt::Display for CerError {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(out, "CER framing: {self:?}")
    }
}
impl core::error::Error for CerError {}

/// Additional budgets for typed input. See [crate::schema] for accounting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeLimits {
    /// Cumulative framing ceilings.
    pub framing: CerLimits,
    /// Maximum data bytes per logical basic value. Excludes BIT STRING count octets.
    pub value_bytes: usize,
    /// Schema, assembly and validation work. Does not reset at chunk boundaries.
    pub work: usize,
}

impl DecodeLimits {
    pub(crate) fn charge(&mut self, n: usize) -> Result<(), DecodeError> {
        self.work = self.work.checked_sub(n).ok_or(DecodeError::Work)?;
        Ok(())
    }
}

/// Schema construction or typed decode failure. Never includes the input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DecodeError {
    /// Invalid or incomplete framing, or a framing limit.
    Framing(CerError),
    /// Invalid schema or constant.
    Schema,
    /// Tag or constructed bit does not match the selected type.
    Tag,
    /// Duplicate, missing or unrecognized field, or invalid cardinality.
    Membership,
    /// Invalid or noncanonical basic contents.
    Contents,
    /// Unsupported character repertoire or agreement.
    Repertoire,
    /// Noncanonical string form, segment or boundary.
    Fragment,
    /// A value falls outside the selected schema constraint.
    Constraint,
    /// A SET or SET OF is out of canonical order.
    Order,
    /// A component equal to its declared default must be absent.
    DefaultPresent,
    /// The logical value exceeds its byte limit.
    ValueLimit,
    /// Insufficient typed work or character replay allowance.
    Work,
    /// Insufficient slots, retained input or assembly space.
    Workspace,
    /// Numeric projection outside the requested machine width.
    Range,
}

impl From<CerError> for DecodeError {
    fn from(error: CerError) -> Self {
        Self::Framing(error)
    }
}
impl core::fmt::Display for DecodeError {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(out, "CER decode: {self:?}")
    }
}
impl core::error::Error for DecodeError {}
