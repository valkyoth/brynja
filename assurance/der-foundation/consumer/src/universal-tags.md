# DER universal-tag inventory

The read column describes the PKI-compatible `CanonicalValue::decode_primitive`
and its separate container readers. For example, “unsupported” for NULL means
that dispatcher does not decode it; the standalone `BasicType::Null` *does*
read and write it. The paired milestone names the stop responsible for the
standalone codec, not a claim of complete repertoire support. See the
[standalone coverage and remaining work](../../../../release-notes/RELEASE_NOTES_0.34.3.md#coverage-and-remaining-work).
The tag labels follow X.680 (02/2021), Tables 1 and 8. The last column
indexes X.690 (02/2021), read with Erratum 1.

| Tag | ASN.1 type or role | Compatibility read | Paired milestone | X.690 clauses |
| --- | --- | --- | --- | --- |
| 0 | End-of-contents | forbidden | none | 8.1.5, 10.1 |
| 1 | BOOLEAN | primitive | 0.34.2 | 8.2, 11.1 |
| 2 | INTEGER | primitive | 0.34.2 | 8.3 |
| 3 | BIT STRING | primitive | 0.34.2 | 8.6, 10.2, 11.2 |
| 4 | OCTET STRING | primitive | 0.34.2 | 8.7, 10.2 |
| 5 | NULL | unsupported | 0.34.2 | 8.8 |
| 6 | OBJECT IDENTIFIER | primitive | 0.34.2 | 8.19 |
| 7 | ObjectDescriptor | unsupported | 0.34.3 | 8.25 |
| 8 | EXTERNAL / INSTANCE OF | unsupported | 0.34.4 | 8.16, 8.18 |
| 9 | REAL | unsupported | 0.34.3 | 8.5, 11.3 |
| 10 | ENUMERATED | unsupported | 0.34.2 | 8.4 |
| 11 | EMBEDDED PDV | unsupported | 0.34.4 | 8.17 |
| 12 | UTF8String | primitive | 0.34.3 | 8.23, 10.2 |
| 13 | RELATIVE-OID | unsupported | 0.34.2 | 8.20 |
| 14 | TIME | unsupported | 0.34.3 | 8.26, 11.9 |
| 15 | Reserved | unassigned | none | — |
| 16 | SEQUENCE / SEQUENCE OF | container | 0.34.4 | 8.9, 8.10 |
| 17 | SET / SET OF | container | 0.34.4 | 8.11, 8.12, 10.3, 11.6 |
| 18 | NumericString | primitive | 0.34.3 | 8.23, 10.2 |
| 19 | PrintableString | primitive | 0.34.3 | 8.23, 10.2 |
| 20 | TeletexString (T61String) | unsupported | 0.34.3 | 8.23, 10.2 |
| 21 | VideotexString | unsupported | 0.34.3 | 8.23, 10.2 |
| 22 | IA5String | primitive | 0.34.3 | 8.23, 10.2 |
| 23 | UTCTime | primitive | 0.34.3 | 8.25, 11.8 |
| 24 | GeneralizedTime | primitive | 0.34.3 | 8.25, 11.7 |
| 25 | GraphicString | unsupported | 0.34.3 | 8.23, 10.2 |
| 26 | VisibleString (ISO646String) | primitive | 0.34.3 | 8.23, 10.2 |
| 27 | GeneralString | unsupported | 0.34.3 | 8.23, 10.2, 11.4 |
| 28 | UniversalString | primitive | 0.34.3 | 8.23, 10.2 |
| 29 | CHARACTER STRING | unsupported | 0.34.4 | 8.24 |
| 30 | BMPString | primitive | 0.34.3 | 8.23, 10.2 |
| 31 | DATE | unsupported | 0.34.3 | 8.26, 11.9 |
| 32 | TIME-OF-DAY | unsupported | 0.34.3 | 8.26, 11.9 |
| 33 | DATE-TIME | unsupported | 0.34.3 | 8.26, 11.9 |
| 34 | DURATION | unsupported | 0.34.3 | 8.26, 11.9 |
| 35 | OID-IRI | unsupported | 0.34.3 | 8.21 |
| 36 | RELATIVE-OID-IRI | unsupported | 0.34.3 | 8.22 |
| 37+ | Reserved for future assignments | unassigned | none | — |

“Primitive” means the current decoder recognizes the tag and checks the value
within its documented repertoire and numeric bounds. “Container” means the
caller selects a constructed reader: it checks nested framing and, for SET
or SET OF, the corresponding order, **not** field schemas or element types.
“Unsupported” and “unassigned” are not malformed-content errors: the framer
may expose their original bytes without endorsing them. Universal 0 is
rejected by the framer itself. Tag 37 is the first representative of an open
range, not the maximum accepted tag number.
