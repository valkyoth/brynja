#!/usr/bin/env python3
"""Validate the reviewed v0.21.0 canonical ASN.1 value boundary."""

from __future__ import annotations

import hashlib
import re
import tomllib
from pathlib import Path


LIB = Path("crates/brynja-pki/src/lib.rs")
ASN1 = Path("crates/brynja-encoding-der/src/asn1.rs")
BASIC = Path("crates/brynja-encoding-der/src/asn1/basic.rs")
DURATION = Path("crates/brynja-encoding-der/src/asn1/basic/duration.rs")
GENERAL_TIME = Path("crates/brynja-encoding-der/src/asn1/basic/general_time.rs")
GENERAL_DATE = Path("crates/brynja-encoding-der/src/asn1/basic/general_time/date.rs")
INTERVAL = Path("crates/brynja-encoding-der/src/asn1/basic/general_time/interval.rs")
REGISTERED = Path("crates/brynja-encoding-der/src/asn1/basic/registered.rs")
GRAPHICS = Path("crates/brynja-encoding-der/src/asn1/basic/registered/graphics.rs")
C0 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/c0.rs")
C1 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/c1.rs")
G1 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/g1.rs")
IR73 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir73.rs")
IR77 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir77.rs")
IR107 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir107.rs")
IR108 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir108.rs")
MULTIBYTE = Path("crates/brynja-encoding-der/src/asn1/basic/registered/multibyte.rs")
BASIC_PROOFS = Path("crates/brynja-encoding-der/src/asn1/basic/proofs.rs")
REAL = Path("crates/brynja-encoding-der/src/asn1/basic/real.rs")
IRI = Path("crates/brynja-encoding-der/src/asn1/basic/iri.rs")
IRI_TABLE = Path("crates/brynja-encoding-der/src/asn1/basic/iri/repertoire.rs")
BIT_STRING = Path("crates/brynja-encoding-der/src/asn1/bit_string.rs")
CONSTRUCTED = Path("crates/brynja-encoding-der/src/asn1/constructed.rs")
ERROR = Path("crates/brynja-encoding-der/src/asn1/error.rs")
INTEGER = Path("crates/brynja-encoding-der/src/asn1/integer.rs")
OID = Path("crates/brynja-encoding-der/src/asn1/object_identifier.rs")
STRING = Path("crates/brynja-encoding-der/src/asn1/string.rs")
TIME = Path("crates/brynja-encoding-der/src/asn1/time.rs")
USEFUL_TIME = Path("crates/brynja-encoding-der/src/asn1/time/useful.rs")
VALUE = Path("crates/brynja-encoding-der/src/asn1/value.rs")
TEST = Path("crates/brynja-pki/tests/asn1.rs")
MANIFEST = Path("crates/brynja-pki/Cargo.toml")
PACKAGE_POLICY = Path("package-policy.toml")
SOURCES = (
    LIB,
    ASN1,
    BASIC,
    DURATION,
    GENERAL_TIME,
    GENERAL_DATE,
    INTERVAL,
    REGISTERED,
    GRAPHICS,
    C0,
    C1,
    G1,
    IR73,
    IR77,
    IR107,
    IR108,
    MULTIBYTE,
    BASIC_PROOFS,
    REAL,
    IRI,
    IRI_TABLE,
    BIT_STRING,
    CONSTRUCTED,
    ERROR,
    INTEGER,
    OID,
    STRING,
    TIME,
    USEFUL_TIME,
    VALUE,
)
EXPECTED_SHA256 = {
    LIB: "9c112442ef79295cb573c1167988e5d70b3fa099026b9aebc972d40e5d68bb31",
    ASN1: "29ce934648d631ecda008fbe941fc372ce4a1603bda0f61a9b2e2740a8a0262b",
    BASIC: "09a8b81bf3e16a48fcbc62ca559def231a41e227bf6fa50c1bec487102fe2096",
    REGISTERED: "c8ca875e84f01e81caaee1944d12ec812bd37e7afff8b2249930e4d7594e9c94",
    GRAPHICS: "3b3d50d73293cde93c00758a14a5ba31ecb60e2899c55bcb41cda7ed45828c1d",
    C1: "bf425daf0f0177c77882f6cf393964eb3662bfc21364ee4fa69859003a871bfa",
    IR77: "9e44c0ab7ee6e78a0656cd340d70db367ea5d2ea417da764217697da9f742411",
    IR107: "7cf47de19b07584a756680480d7cf7087f9c4d685da38c367666351d3ca2e12b",
    C0: "4999aa71704bf1231825c36ba1af8100172a5ccc43eb47d712cb6f3fcfa3918d",
    IR108: "5bf04b115ff8ae8c2edfd385591b1a0d0b7bf4c834986b3b58986245b25a47a4",
    IR73: "dbcf891146720fb8d04920b40dde91566d23b68fc70923ca81379e0394c07962",
    MULTIBYTE: "1138dbc5bffa2879657daf3a5f1ec1029636e58a8aae65b3909e03d3dfa6998e",
    G1: "7270e2cbf7d634e07a56c867ec073994dc327c919625f63efd8d8d40437b3dcf",
    GENERAL_TIME: "b43133229ac29efe586c17ae9ce20964ca4cf82784ab67e6fe856a7a7e6edaf2",
    GENERAL_DATE: "7054c8135c541c37e7712ddd762e9d001ede009c64aed8551a8c67527fae99fe",
    INTERVAL: "bf5875f11ca6794d5ceecf5c6756a31498e892bf138e31a01c68dd84bbc075cf",
    DURATION: "a1060f3ac3bca8fc68929d2d26badf8cfc7520b33c3205ff5334fb883db0b576",
    IRI: "9fabc2f69e4793d7306f6d4cb190ba1a8c70004bc1c02f408f712d27a7f068cb",
    IRI_TABLE: "a42559bacaa23921587d1802fb1be6d2a80c74882d2db2e22d2d93bd830ebe64",
    REAL: "cf25e147b92e57224bc5be8267d36b7f15b57ce16a24e5d2658bdf4dc6c3dce2",
    BASIC_PROOFS: "da7465d50a5ce4a0b8eec6a8d1420c1c9b8ef3fe3699d5d70e859e144e9c07b1",
    BIT_STRING: "bd06c8b24f3b9eeebea4cfc57a76c992c3861c80057ba3703e4f49cdffac3538",
    CONSTRUCTED: "2cb44f57ceb5404e3caacd92d76c5f2bd1ba22e285cb8e973aa2b7591a9075fc",
    ERROR: "2264d4ad77fc29ac8c81e144ada54fe7de306abb744d4f5fb6198676c8a55340",
    INTEGER: "e096e93507953ce5da2cf8a2e6309b6dd9173e3152b093a648cd32ae55fb36c8",
    OID: "6d38ad8b5c9d9bb5f369a7072cf1433984a13cbf7ff8485b0de49d7b39807253",
    STRING: "45f25537bed77dda3c239008045c8970c7f20ef817372faf73cb09fedf8286f9",
    TIME: "bb0de4a337596f7c8bbbbdaf41c85adf54bdf3d3f7e067a73a448b3c23f03539",
    USEFUL_TIME: "4a16c7445f6fd7ec67054a78796831933d11bf277c721138adcfd22fc7ede0cf",
    VALUE: "4f7ccf770eb0b9ca2b729174a9a1bba8a52c1eb6b7807a893a2d2efd7b22f69d",
}


class Asn1ValuePolicyError(RuntimeError):
    """The reviewed ASN.1 value boundary differs from policy."""


def fail(message: str) -> None:
    raise Asn1ValuePolicyError(message)


def code_without_comments(text: str) -> str:
    return "\n".join(line.split("//", 1)[0] for line in text.splitlines())


def require(code: str, token: str, label: str) -> None:
    if token not in code:
        fail(f"{label} drift: {token}")


def load_sources(root: Path) -> dict[Path, tuple[str, str]]:
    loaded = {}
    for relative in SOURCES:
        source = root / relative
        if not source.is_file() or source.is_symlink():
            fail(f"ASN.1 source must be a regular file: {relative}")
        text = source.read_text(encoding="utf-8")
        if len(text.splitlines()) > 500:
            fail(f"ASN.1 source exceeds 500 lines: {relative}")
        loaded[relative] = (text, code_without_comments(text))
    return loaded


def validate_structure(sources: dict[Path, tuple[str, str]]) -> None:
    all_code = "\n".join(code for _text, code in sources.values())
    for forbidden in (
        "unsafe",
        'extern "C"',
        "std::",
        "alloc::",
        "Vec<",
        "Box<",
        "HashMap",
        "Provider",
        "Socket",
        "TcpStream",
        "UdpSocket",
        "decrypt(",
        "encrypt(",
        "verify_signature",
        "static mut",
        "Atomic",
        "thread_local",
    ):
        if forbidden in all_code:
            fail(f"ASN.1 values crossed forbidden boundary: {forbidden}")
    if re.search(r"\bString\b", all_code):
        fail("ASN.1 values crossed forbidden boundary: String")

    library = sources[LIB][1]
    for token in (
        "#![no_std]",
        "pub const BOUNDED_DER_READER_IMPLEMENTED: bool = true;",
        "pub const CANONICAL_ASN1_PRIMITIVES_IMPLEMENTED: bool = true;",
        "pub const IMPLEMENTED: bool = false;",
    ):
        require(library, token, "PKI package")

    for token in ("element.encoded().len() != wire.len()", "Self::Enumerated => 10",
                  "require_primitive(element, self.tag())", "contents.len() > max_octets"):
        require(sources[BASIC][1], token, "typed basic codec")

    integer = sources[INTEGER][1]
    for token in (
        "pub struct CanonicalInteger<'input>",
        "bytes.split_first()",
        "first == 0 && second & 0x80 == 0",
        "first == 0xff && second & 0x80 != 0",
        "checked_sub(input.len())",
        "IntegerValueError::Negative",
        "IntegerValueError::Overflow",
    ):
        require(integer, token, "INTEGER")

    bit_string = sources[BIT_STRING][1]
    for token in (
        "pub struct BitString<'input>",
        "unused_bits > 7",
        "last & mask != 0",
        "checked_mul(8)",
        "pub struct OctetString<'input>",
    ):
        require(bit_string, token, "string octets")

    oid = sources[OID][1]
    for token in (
        "pub struct ObjectIdentifier<'input>",
        "if first == 0x80",
        "checked_mul(128)",
        "octet & 0x80 == 0",
        "pub struct ObjectIdentifierArcs<'input>",
    ):
        require(oid, token, "OBJECT IDENTIFIER")

    string = sources[STRING][1]
    for token in (
        "pub enum CharacterStringKind",
        "core::str::from_utf8(bytes).is_ok()",
        "octet.is_ascii_digit()",
        "octet.is_ascii_alphanumeric()",
        "bytes.iter().all(u8::is_ascii)",
        "char::from_u32(u32::from_be_bytes(array)).is_some()",
        "!(0xd800..=0xdfff).contains(&scalar)",
    ):
        require(string, token, "character strings")

    time = sources[TIME][1]
    for token in (
        "encoded.len() != 13",
        "encoded.last().copied() != Some(b'Z')",
        "encoded.get(14).copied() != Some(b'.')",
        "digits.last().copied() == Some(b'0')",
        "day > days_in_month(year, month)",
        "hour > 23",
        "minute > 59",
        "second > 59",
        "is_leap_year(year)",
    ):
        require(time, token, "time values")

    constructed = sources[CONSTRUCTED][1]
    for token in (
        "pub struct CanonicalSequence<'input>",
        "pub struct CanonicalSet<'input>",
        "pub struct CanonicalSetOf<'input>",
        "prior >= key",
        "padded_compare(prior, child.encoded()) == Ordering::Greater",
        "Reader::<STACK>::new",
        "element.depth() == 0",
    ):
        require(constructed, token, "constructed values")

    value = sources[VALUE][1]
    for token in (
        "pub enum CanonicalValue<'input>",
        "pub fn decode_primitive",
        "[0] => Ok(false)",
        "[0xff] => Ok(true)",
        "Err(Asn1Error::UnsupportedType)",
    ):
        require(value, token, "canonical dispatch")

    errors = sources[ERROR][1]
    require(errors, "pub enum Asn1Error", "closed errors")
    if re.search(r"^\s+[A-Z][A-Za-z0-9_]*\s*\{", errors, re.MULTILINE):
        fail("ASN.1 errors gained payload fields")


def validate_tests(root: Path) -> None:
    path = root / TEST
    if not path.is_file() or path.is_symlink():
        fail("ASN.1 tests must be a regular file")
    text = path.read_text(encoding="utf-8")
    if len(text.splitlines()) > 500:
        fail("ASN.1 tests exceed 500 lines")
    for token in (
        "fn canonical_booleans_are_exact",
        "fn integers_are_minimal_and_checked_before_conversion",
        "fn bit_and_octet_strings_preserve_exact_borrows",
        "fn object_identifiers_are_minimal_terminated_and_bounded",
        "fn admitted_character_strings_validate_complete_repertoires",
        "fn utc_and_generalized_times_enforce_calendar_and_der_forms",
        "fn sequence_set_and_set_of_are_distinct_canonical_boundaries",
        "fn exhaustive_boolean_bit_padding_and_two_octet_oid_corpora",
    ):
        require(text, token, "ASN.1 tests")


def validate_package(root: Path) -> None:
    manifest = tomllib.loads((root / MANIFEST).read_text(encoding="utf-8"))
    if set(manifest.get("dependencies", {})) != {"brynja-encoding-der"}:
        fail("brynja-pki must depend only on brynja-encoding-der")
    if manifest.get("features") != {"default": []}:
        fail("brynja-pki features changed")
    policy = tomllib.loads((root / PACKAGE_POLICY).read_text(encoding="utf-8"))
    expected = {
        "class": "modern-shared",
        "publish": "crates-io",
        "required": ["brynja-encoding-der"],
        "optional": {},
    }
    if policy["packages"].get("brynja-pki") != expected:
        fail("brynja-pki package classification changed")


def validate_hashes(sources: dict[Path, tuple[str, str]]) -> None:
    for relative, (text, _code) in sources.items():
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if digest != EXPECTED_SHA256[relative]:
            fail(f"ASN.1 reviewed source hash drift: {relative}")


def validate(root: Path) -> None:
    sources = load_sources(root)
    validate_structure(sources)
    validate_tests(root)
    validate_package(root)
    validate_hashes(sources)
