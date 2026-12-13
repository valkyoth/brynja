//! Copyable metadata only. Ranges refer to the original byte stream.
use crate::TagClass;
use core::ops::Range;

/// The exact identifier's class, constructed bit and numeric tag.
/// These fields do not select a type or validate its contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tag {
    pub(crate) class: TagClass,
    pub(crate) constructed: bool,
    pub(crate) number: u64,
}

impl Tag {
    /// Identifier class.
    #[must_use]
    pub const fn class(self) -> TagClass {
        self.class
    }
    /// True for a constructed identifier.
    #[must_use]
    pub const fn is_constructed(self) -> bool {
        self.constructed
    }
    /// Decoded low or high tag number.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.number
    }
}

/// Length declared on the wire, distinct from the eventual contents range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BerLength {
    /// Short or long form; the original spelling is in the header.
    Definite(usize),
    /// A constructed value delimited by end-of-contents.
    Indefinite,
}

/// Provisional header. A start event is not a completed value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BerHeader {
    pub(crate) tag: Tag,
    pub(crate) length: BerLength,
    pub(crate) depth: usize,
    pub(crate) start: usize,
    pub(crate) body: usize,
}

impl BerHeader {
    /// The decoded identifier.
    #[must_use]
    pub const fn tag(self) -> Tag {
        self.tag
    }
    /// The declared length, not including a terminator.
    #[must_use]
    pub const fn length(self) -> BerLength {
        self.length
    }
    /// Number of enclosing constructed values; the root is at zero.
    #[must_use]
    pub const fn depth(self) -> usize {
        self.depth
    }
    /// Identifier and length bytes, including any leading zero length digits.
    #[must_use]
    pub const fn range(self) -> Range<usize> {
        self.start..self.body
    }
}

/// One fully delimited frame. Offsets start at zero in the first chunk.
/// Retain the original bytes if you need to use these ranges later.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BerFrame {
    pub(crate) header: BerHeader,
    pub(crate) contents_end: usize,
    pub(crate) end: usize,
}

impl BerFrame {
    /// Metadata for the opening header.
    #[must_use]
    pub const fn header(self) -> BerHeader {
        self.header
    }
    /// Original contents, including nested terminators but not this frame's own.
    #[must_use]
    pub const fn contents(self) -> Range<usize> {
        self.header.body..self.contents_end
    }
    /// Exact received encoding, including this frame's terminator if any.
    #[must_use]
    pub const fn encoded(self) -> Range<usize> {
        self.header.start..self.end
    }
}

/// Framing events in wire order. Each constructed start has one end on success.
/// Even a completed child is provisional until the reader accepts the whole root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BerEvent {
    /// Opening a constructed value.
    Start(BerHeader),
    /// All primitive contents arrived (including an empty body).
    Primitive(BerFrame),
    /// All children ended; any mandatory terminator has been consumed.
    End(BerFrame),
}
