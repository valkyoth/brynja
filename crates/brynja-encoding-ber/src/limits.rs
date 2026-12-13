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
