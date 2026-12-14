use crate::Error;

// X.680 §§11-12. These are normalized descriptors, not source text.
// Source importers must fold non-breaking hyphens to ASCII first.
pub(super) fn validate(name: &str, reference: bool) -> Result<(), Error> {
    let mut bytes = name.bytes();
    let first = bytes.next().ok_or(Error::InvalidName)?;
    let correct_case = if reference {
        first.is_ascii_uppercase()
    } else {
        first.is_ascii_lowercase()
    };
    if !correct_case
        || name.ends_with('-')
        || name.contains("--")
        || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || (reference && reserved(name))
    {
        return Err(Error::InvalidName);
    }
    Ok(())
}

#[rustfmt::skip]
fn reserved(name: &str) -> bool {
    matches!(name,
        "ABSENT" | "ABSTRACT-SYNTAX" | "ALL" | "APPLICATION" | "AUTOMATIC" |
        "BEGIN" | "BIT" | "BMPString" | "BOOLEAN" | "BY" | "CHARACTER" |
        "CHOICE" | "CLASS" | "COMPONENT" | "COMPONENTS" | "CONSTRAINED" |
        "CONTAINING" | "DATE" | "DATE-TIME" | "DEFAULT" | "DEFINITIONS" |
        "DURATION" | "EMBEDDED" | "ENCODED" | "ENCODING-CONTROL" | "END" |
        "ENUMERATED" | "EXCEPT" | "EXPLICIT" | "EXPORTS" | "EXTENSIBILITY" |
        "EXTERNAL" | "FALSE" | "FROM" | "GeneralizedTime" | "GeneralString" |
        "GraphicString" | "IA5String" | "IDENTIFIER" | "IMPLICIT" | "IMPLIED" |
        "IMPORTS" | "INCLUDES" | "INSTANCE" | "INSTRUCTIONS" | "INTEGER" |
        "INTERSECTION" | "ISO646String" | "MAX" | "MIN" | "MINUS-INFINITY" |
        "NOT-A-NUMBER" | "NULL" | "NumericString" | "OBJECT" | "ObjectDescriptor" |
        "OCTET" | "OF" | "OID-IRI" | "OPTIONAL" | "PATTERN" | "PDV" |
        "PLUS-INFINITY" | "PRESENT" | "PrintableString" | "PRIVATE" | "REAL" |
        "RELATIVE-OID" | "RELATIVE-OID-IRI" | "SEQUENCE" | "SET" | "SETTINGS" |
        "SIZE" | "STRING" | "SYNTAX" | "T61String" | "TAGS" | "TeletexString" |
        "TIME" | "TIME-OF-DAY" | "TRUE" | "TYPE-IDENTIFIER" | "UNION" | "UNIQUE" |
        "UNIVERSAL" | "UniversalString" | "UTCTime" | "UTF8String" | "VideotexString" |
        "VisibleString" | "WITH")
}
