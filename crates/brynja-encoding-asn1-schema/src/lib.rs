//! Wire-independent ASN.1 type descriptors for linked modules.
//!
//! [`Schema::check`] validates the complete table, including definitions
//! unreachable from any particular root. Nothing parses ASN.1 source,
//! selects a transfer syntax, decodes a value, or infers a schema from a tag.
//! Tables are borrowed, keys are stable within a linked set, and no global
//! state, allocation or recursive call stack is used.
//!
//! See [`Limits`] for resource accounting. A checked schema borrows its
//! slots until the last use. On error there is no checked handle and the
//! workspace can be reused immediately. Use only public schema metadata.
#![no_std]
#![forbid(unsafe_code)]

mod builtin;
mod check;
mod model;
mod names;
mod resolve;
mod tags;

pub use builtin::Builtin;
pub use model::{
    Component, Definition, Element, Kind, Module, ModuleId, Name, Prefix, Tag, TagDefault, Tagging,
    TypeId,
};

/// Outermost tag information, without inventing a tag for CHOICE or open types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outer {
    /// Exactly one tag.
    Single(Tag),
    /// Tags of the alternatives of this CHOICE.
    Choice(TypeId),
    /// Open type: overlaps any tag until explicitly tagged.
    Open,
}

/// The effective type at a definition or component occurrence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Resolved {
    /// Concrete definition after following references, selections and prefixes.
    pub base: TypeId,
    /// Outermost tag or the reason a single tag is unavailable.
    pub outer: Outer,
    /// Mode of the outermost applied prefix, or none for an unprefixed type.
    pub tagging: Option<Tagging>,
}

/// A slot is required for every definition, including anonymous definitions.
/// Its contents are private scratch; no initialization beyond [`Slot::EMPTY`]
/// is necessary and no clearing is promised.
#[derive(Clone, Copy)]
pub struct Slot {
    resolved: Option<Resolved>,
    automatic: bool,
    productive: bool,
    // Two independent iterative cursors for comparing CHOICE tag sets.
    cursors: [tags::Frame; 2],
}

impl Slot {
    /// Initial storage for one definition.
    pub const EMPTY: Self = Self {
        resolved: None,
        automatic: false,
        productive: false,
        cursors: [tags::Frame::EMPTY; 2],
    };
}

/// Inclusive bounds for a single call to [`Schema::check`].
///
/// Each module, definition, import and component is charged. Work also
/// counts metadata bytes, name comparisons, link lookups, fixed-point
/// visits and tag searches. Ordered ID tables permit binary search, so
/// a lookup costs at most logarithmic time per charge. The exact work
/// count is deterministic for fixed tables and this implementation;
/// use [`Schema::usage`] to measure a known schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Number of modules.
    pub modules: usize,
    /// Number of definitions.
    pub types: usize,
    /// Total number of imported keys.
    pub imports: usize,
    /// Total components, including alternatives and collection elements.
    pub components: usize,
    /// Aggregate bytes of names and instruction metadata, counted per use.
    pub text_bytes: usize,
    /// Cumulative validation budget.
    pub work: usize,
}

/// Failure to construct a checked schema. No partial schema is returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Module count exhausted.
    Modules,
    /// Definition count exhausted.
    Types,
    /// Import count exhausted.
    Imports,
    /// Component count exhausted.
    Components,
    /// Metadata byte count exhausted.
    TextBytes,
    /// Insufficient work budget.
    Work,
    /// Fewer slots than definitions.
    Workspace,
    /// Duplicate or out-of-order module, type or import keys.
    KeyOrder,
    /// Unknown module key.
    MissingModule(ModuleId),
    /// Unknown type key.
    MissingType(TypeId),
    /// Import of a local or non-exported type, or missing import.
    Import(TypeId),
    /// Invalid normalized reference name or identifier.
    InvalidName,
    /// Reused name within one namespace.
    DuplicateName,
    /// Missing encoding instruction.
    EmptyInstruction,
    /// CHOICE without alternatives or with an omittable alternative.
    InvalidChoice,
    /// Selection from a non-CHOICE or of a missing alternative.
    InvalidSelection(TypeId),
    /// Circular references, prefixes or selections with no concrete shape.
    ReferenceCycle(TypeId),
    /// No structurally finite inhabitant exists for this type.
    Unproductive(TypeId),
    /// A tag search encounters a cycle of untagged alternatives.
    ChoiceCycle,
    /// User-supplied universal tag or illegal implicit tagging.
    InvalidPrefix,
    /// Indistinguishable components or alternatives.
    AmbiguousTag(TypeId),
    /// An automatic tag number exceeds the representation.
    TagOverflow,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ASN.1 schema: {self:?}")
    }
}

impl core::error::Error for Error {}

/// Immutable linked type table. Keys are scoped to this schema, not
/// capabilities transferable to arbitrary other tables.
pub struct Schema<'a> {
    tables: Tables<'a>,
    slots: &'a [Slot],
    usage: Limits,
}

#[derive(Clone, Copy)]
struct Tables<'a> {
    modules: &'a [Module<'a>],
    types: &'a [Definition<'a>],
}

impl<'a> Tables<'a> {
    fn index(self, id: TypeId) -> Result<usize, Error> {
        self.types
            .binary_search_by_key(&id, |d| d.id)
            .map_err(|_| Error::MissingType(id))
    }

    fn get(self, id: TypeId) -> Result<&'a Definition<'a>, Error> {
        self.types
            .get(self.index(id)?)
            .ok_or(Error::MissingType(id))
    }

    fn module(self, id: ModuleId) -> Result<&'a Module<'a>, Error> {
        let i = self
            .modules
            .binary_search_by_key(&id, |m| m.id)
            .map_err(|_| Error::MissingModule(id))?;
        self.modules.get(i).ok_or(Error::MissingModule(id))
    }
}

impl<'a> Schema<'a> {
    /// Check strictly increasing module and definition keys, names, links,
    /// type structure, finite recursion and tag disjointness. All component
    /// lists must already be expanded. Does not check values or constraints.
    pub fn check(
        modules: &'a [Module<'a>],
        types: &'a [Definition<'a>],
        slots: &'a mut [Slot],
        limits: Limits,
    ) -> Result<Self, Error> {
        check::validate(Tables { modules, types }, slots, limits)
    }

    /// Resources used by the successful check.
    #[must_use]
    pub const fn usage(&self) -> Limits {
        self.usage
    }

    /// The module declaring a type controls its tagging environment.
    #[must_use]
    pub fn module(&self, id: ModuleId) -> Option<&'a Module<'a>> {
        self.tables.module(id).ok()
    }

    /// Original declaration, preserving names and all written prefixes.
    #[must_use]
    pub fn definition(&self, id: TypeId) -> Option<&'a Definition<'a>> {
        self.tables.get(id).ok()
    }

    /// Resolve a definition's effective shape in logarithmic time.
    #[must_use]
    pub fn resolve(&self, id: TypeId) -> Option<Resolved> {
        self.slots.get(self.tables.index(id).ok()?)?.resolved
    }

    /// Resolve a direct component of a SEQUENCE, SET or CHOICE in declaration
    /// order, including textual or automatic tagging at that occurrence.
    #[must_use]
    pub fn component(&self, id: TypeId, position: usize) -> Option<(&'a Component<'a>, Resolved)> {
        let base = self.definition(self.resolve(id)?.base)?;
        let field = base.kind.components()?.get(position)?;
        let mode = self.module(base.module)?.tags;
        let auto = self.slots.get(self.tables.index(base.id).ok()?)?.automatic;
        let shape = self.resolve(field.ty)?;
        Some((
            field,
            resolve::apply(shape, field, position, mode, auto).ok()?,
        ))
    }
}

impl<'a> Kind<'a> {
    fn components(self) -> Option<&'a [Component<'a>]> {
        match self {
            Self::Sequence(list) | Self::Set(list) | Self::Choice(list) => Some(list),
            _ => None,
        }
    }
}
