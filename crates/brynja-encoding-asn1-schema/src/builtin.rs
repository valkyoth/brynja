use crate::Tag;

/// ASN.1 types with a fixed universal tag, excluding the four collections.
///
/// This describes type identity, not a value or its transfer syntax. In
/// particular, the same tag can identify several distinct type constructors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Builtin {
    /// BOOLEAN.
    Boolean,
    /// INTEGER, with or without named numbers.
    Integer,
    /// BIT STRING, with or without named bits.
    BitString,
    /// OCTET STRING.
    OctetString,
    /// NULL.
    Null,
    /// OBJECT IDENTIFIER.
    ObjectIdentifier,
    /// ObjectDescriptor.
    ObjectDescriptor,
    /// EXTERNAL.
    External,
    /// INSTANCE OF (information object binding is separate).
    InstanceOf,
    /// REAL.
    Real,
    /// ENUMERATED.
    Enumerated,
    /// EMBEDDED PDV.
    EmbeddedPdv,
    /// UTF8String.
    Utf8String,
    /// RELATIVE-OID.
    RelativeOid,
    /// TIME.
    Time,
    /// NumericString.
    NumericString,
    /// PrintableString.
    PrintableString,
    /// TeletexString, also called T61String.
    TeletexString,
    /// VideotexString.
    VideotexString,
    /// IA5String.
    Ia5String,
    /// UTCTime.
    UtcTime,
    /// GeneralizedTime.
    GeneralizedTime,
    /// GraphicString.
    GraphicString,
    /// VisibleString, also called ISO646String.
    VisibleString,
    /// GeneralString.
    GeneralString,
    /// UniversalString.
    UniversalString,
    /// Unrestricted CHARACTER STRING.
    CharacterString,
    /// BMPString.
    BmpString,
    /// DATE.
    Date,
    /// TIME-OF-DAY.
    TimeOfDay,
    /// DATE-TIME.
    DateTime,
    /// DURATION.
    Duration,
    /// OID-IRI.
    OidIri,
    /// RELATIVE-OID-IRI.
    RelativeOidIri,
}

impl Builtin {
    /// Outermost ASN.1 tag (X.680 tables 1 and 8), before any prefixes.
    #[must_use]
    pub const fn tag(self) -> Tag {
        use Builtin::*;
        Tag::Universal(match self {
            Boolean => 1,
            Integer => 2,
            BitString => 3,
            OctetString => 4,
            Null => 5,
            ObjectIdentifier => 6,
            ObjectDescriptor => 7,
            External | InstanceOf => 8,
            Real => 9,
            Enumerated => 10,
            EmbeddedPdv => 11,
            Utf8String => 12,
            RelativeOid => 13,
            Time => 14,
            NumericString => 18,
            PrintableString => 19,
            TeletexString => 20,
            VideotexString => 21,
            Ia5String => 22,
            UtcTime => 23,
            GeneralizedTime => 24,
            GraphicString => 25,
            VisibleString => 26,
            GeneralString => 27,
            UniversalString => 28,
            CharacterString => 29,
            BmpString => 30,
            Date => 31,
            TimeOfDay => 32,
            DateTime => 33,
            Duration => 34,
            OidIri => 35,
            RelativeOidIri => 36,
        })
    }
}
