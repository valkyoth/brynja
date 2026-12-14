use crate::Builtin;

/// A stable caller-assigned module key, not a row offset or an OID.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ModuleId(pub u32);

/// A stable type key, unique across the entire linked set of modules.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TypeId(pub u32);

/// Tags are ordered by class, then by number (X.680 §8.6).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Tag {
    /// Reserved for the standard. Not permitted in user prefixes.
    Universal(u8),
    /// APPLICATION.
    Application(u64),
    /// Context-specific.
    Context(u64),
    /// PRIVATE.
    Private(u64),
}

/// Module default, applied at the site of the definition, never at import.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TagDefault {
    /// EXPLICIT TAGS, also the default when unspecified.
    #[default]
    Explicit,
    /// IMPLICIT TAGS.
    Implicit,
    /// AUTOMATIC TAGS (applies independently to each component list).
    Automatic,
}

/// Tagging after resolving any default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tagging {
    /// Add the tag.
    Explicit,
    /// Replace the outer tag.
    Implicit,
}

/// A written tag, with an optional explicit choice of tagging mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prefix {
    /// Application, context-specific or private tag.
    pub tag: Tag,
    /// None selects the default in the enclosing module.
    pub mode: Option<Tagging>,
}

/// A linked module. Module labels are unique within the input.
#[derive(Clone, Copy, Debug)]
pub struct Module<'a> {
    /// Stable identity.
    pub id: ModuleId,
    /// Normalized module reference.
    pub name: &'a str,
    /// Applies to definitions in this module only.
    pub tags: TagDefault,
    /// Strictly increasing exported type keys from other modules.
    pub imports: &'a [TypeId],
}

/// Visibility of a type definition after module linking.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Name<'a> {
    /// An inline type given a stable key but no reference name.
    Anonymous,
    /// A named type visible only in its module.
    Local(&'a str),
    /// A named type available for explicit import.
    Exported(&'a str),
}

impl<'a> Name<'a> {
    /// Return the declared reference name, if any.
    #[must_use]
    pub const fn text(self) -> Option<&'a str> {
        match self {
            Self::Anonymous => None,
            Self::Local(name) | Self::Exported(name) => Some(name),
        }
    }
}

/// A named component or alternative. Use the prefix here for a tag
/// written on this component, not for one already on a referenced type.
#[derive(Clone, Copy, Debug)]
pub struct Component<'a> {
    /// Identifier, unique within this list.
    pub name: &'a str,
    /// Referenced type.
    pub ty: TypeId,
    /// Textual prefix, if present.
    pub prefix: Option<Prefix>,
    /// May be absent (OPTIONAL or DEFAULT). Always false for alternatives.
    pub omittable: bool,
}

/// Element of a SEQUENCE OF or SET OF.
#[derive(Clone, Copy, Debug)]
pub struct Element<'a> {
    /// Element type.
    pub ty: TypeId,
    /// Optional element identifier.
    pub name: Option<&'a str>,
}

/// Type shapes after source expansion, before selection of a codec.
/// Component slices are in declaration order, never sorted into wire order.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Kind<'a> {
    /// A standard named type.
    Builtin(Builtin),
    /// SEQUENCE.
    Sequence(&'a [Component<'a>]),
    /// SET.
    Set(&'a [Component<'a>]),
    /// CHOICE, with at least one alternative.
    Choice(&'a [Component<'a>]),
    /// SEQUENCE OF.
    SequenceOf(Element<'a>),
    /// SET OF.
    SetOf(Element<'a>),
    /// A local or imported type reference.
    Alias(TypeId),
    /// A tagged type. Multiple tags are represented by nested definitions.
    Tagged(Prefix, TypeId),
    /// An encoding instruction, preserved as opaque metadata, never executed.
    EncodingPrefixed {
        /// Resolved encoding reference and instruction text.
        instruction: &'a str,
        /// Type without the instruction.
        ty: TypeId,
    },
    /// A selected CHOICE alternative.
    Selection {
        /// Reference to the CHOICE.
        choice: TypeId,
        /// Alternative identifier.
        alternative: &'a str,
    },
    /// Object class field of a known fixed type.
    FixedField(TypeId),
    /// Open type from an object class field. No value binding is implied.
    Open,
}

/// One entry in the global type table.
#[derive(Clone, Copy, Debug)]
pub struct Definition<'a> {
    /// Stable key.
    pub id: TypeId,
    /// Defining module.
    pub module: ModuleId,
    /// Local name and export status.
    pub name: Name<'a>,
    /// Abstract shape.
    pub kind: Kind<'a>,
}
