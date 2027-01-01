//! Opaque register and prefix states. A chart lookup is not permission to
//! designate it at a given location, and a pending mark is not a character.
use super::{RegisteredError, RegisteredKind, g1, graphics, multibyte};

/// An identified primary graphic register.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct G0(graphics::G0);

impl G0 {
    /// ASCII.
    pub const IR_6: Self = Self(graphics::G0::Ir6);
    /// T.61 primary set.
    pub const IR_102: Self = Self(graphics::G0::Ir102);
    /// X3.110 supplementary set.
    pub const IR_128: Self = Self(graphics::G0::Ir128);
    // Only CPT can address the unassigned cells of these Japanese charts.
    pub(in super::super) const IR_13: Self = Self(graphics::G0::Ir13);
    pub(in super::super) const IR_42: Self = Self(graphics::G0::Multibyte(multibyte::Set::Ir42));
    pub(in super::super) const IR_87: Self = Self(graphics::G0::Multibyte(multibyte::Set::Ir87));
    /// JIS X 0208:1990, distinct from IR 87.
    pub const IR_168: Self = Self(graphics::G0::Multibyte(multibyte::Set::Ir168));

    /// Whether a graphic in this set consumes a pair of bytes.
    #[must_use]
    pub const fn is_multibyte(self) -> bool {
        matches!(self.0, graphics::G0::Multibyte(_))
    }
}

/// Read a G0 designation after ESC, including revision and multibyte prefixes.
/// Return the matching chart for this string kind and the unconsumed suffix.
pub fn g0_designation(
    kind: RegisteredKind,
    intermediate: u8,
    rest: &[u8],
) -> Result<(G0, &[u8]), RegisteredError> {
    let (chart, rest) = super::g0_designation(kind, intermediate, rest)?;
    Ok((G0(chart), rest))
}

/// A registered 96-position graphic chart.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct G1(g1::G1);

/// Look up a G1 final byte. Use [`G1::check_kind`] for the service-specific subset.
pub fn g1_chart(final_byte: u8) -> Result<G1, RegisteredError> {
    g1::chart(final_byte).map(G1)
}

impl G1 {
    /// Mosaic chart.
    pub const IR_129: Self = Self(g1::G1::Ir129);
    /// Supplementary chart with nonspacing marks.
    pub const IR_142: Self = Self(g1::G1::Ir142);
    /// Vietnamese chart.
    pub const IR_180: Self = Self(g1::G1::Ir180);

    /// Check the X.680 registration list for this type.
    pub fn check_kind(self, kind: RegisteredKind) -> Result<(), RegisteredError> {
        self.0.check_kind(kind)
    }

    /// May this chart and logical GR position follow the current prefix?
    #[must_use]
    pub fn accepts_prefix(self, prefix: Pending, gr: u8) -> bool {
        self.0.accepts_prefix(prefix.0, gr)
    }

    /// Validate a graphic without a preceding character.
    pub fn graphic(self, octet: u8) -> Result<Pending, RegisteredError> {
        self.0.graphic(octet).map(Pending)
    }

    /// Validate a graphic following the indicated character.
    pub fn following(self, octet: u8, previous: Adjacent) -> Result<Pending, RegisteredError> {
        self.0.following(octet, previous.0).map(Pending)
    }

    /// Adjacency after a validated G1 position.
    #[must_use]
    pub fn adjacency(self, gr: u8) -> Adjacent {
        Adjacent(self.0.adjacency(gr))
    }
}

/// Unfinished combining mark or stack of marks. A complete stream must end at NONE.
#[derive(Clone, Copy, Eq, PartialEq)]
#[must_use]
pub struct Pending(super::Pending);

impl Pending {
    /// No outstanding graphic operand.
    pub const NONE: Self = Self(super::Pending::None);

    /// Consume a G0 item starting with the supplied octet, returning the suffix.
    pub fn consume(
        self,
        set: G0,
        first: u8,
        rest: &[u8],
    ) -> Result<(Self, &[u8]), RegisteredError> {
        let (next, tail) = self.0.consume(set.0, first, rest)?;
        Ok((Self(next), tail))
    }

    /// Check whether an intervening control is permitted.
    pub fn control(self) -> Result<(), RegisteredError> {
        self.0.control()
    }

    /// Consume a SPACE after any outstanding mark.
    pub fn space(self) -> Result<Self, RegisteredError> {
        self.0.space().map(Self)
    }
}

/// Whether a T.61, ISO 6937 or X3.110 accent may be combined with this letter.
#[must_use]
pub fn accented(mark: u8, letter: u8) -> bool {
    graphics::accented(mark, letter)
}

/// Relevant context of the preceding graphic, independent of byte position.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Adjacent(graphics::Adjacent);

impl Adjacent {
    /// Start or non-graphic character.
    pub const OTHER: Self = Self(graphics::Adjacent::Other);
    /// A graphic without special adjacency rules.
    pub const GRAPHIC: Self = Self(graphics::Adjacent::Graphic);
    /// SPACE with no preceding mark.
    pub const SPACE: Self = Self(graphics::Adjacent::Space);
    /// An IR 6 vowel eligible for combining tones.
    pub const IR_6_VOWEL: Self = Self(graphics::Adjacent::Ir6Vowel);
    /// A spacing graphic in the IR 136 repertoire.
    pub const IR_136_SPACING: Self = Self(graphics::Adjacent::Ir136Spacing);

    /// Classify SPACE after a mark.
    #[must_use]
    pub fn space(prefix: Pending) -> Self {
        Self(graphics::Adjacent::space(prefix.0))
    }

    /// Whether this character counts as a graphic.
    #[must_use]
    pub fn is_graphic(self) -> bool {
        self.0.is_graphic()
    }

    /// Whether a spacing operand can be repeated in IR 136.
    #[must_use]
    pub fn ir136_spacing(self) -> bool {
        self.0.ir136_spacing()
    }

    /// Classify a validated G0 position after any preceding mark.
    pub fn graphic(self, chart: G0, octet: u8, prefix: Pending) -> Result<Self, RegisteredError> {
        self.0.graphic(chart.0, octet, prefix.0).map(Self)
    }

    /// Whether overstriking this character requires a subsequent graphic.
    #[must_use]
    pub fn needs_base(self) -> bool {
        self.0.needs_base()
    }

    /// Classify a backspace after checking the next invocation where required.
    #[must_use]
    pub fn backspace(self) -> Self {
        Self(self.0.backspace())
    }
}
