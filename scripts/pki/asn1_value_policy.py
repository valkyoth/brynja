#!/usr/bin/env python3
"""Validate the reviewed v0.21.0 canonical ASN.1 value boundary."""

from __future__ import annotations

import hashlib
import re
import tomllib
from pathlib import Path


# The registry reads these literal Path declarations without importing this
# policy. For a new source, also update verification_script_bindings.py and
# regenerate verification/extra-checks.json.
LIB = Path("crates/brynja-pki/src/lib.rs")
ASN1 = Path("crates/brynja-encoding-der/src/asn1.rs")
BASIC = Path("crates/brynja-encoding-der/src/asn1/basic.rs")
SCHEMA = Path("crates/brynja-encoding-der/src/schema.rs")
SCHEMA_READ = Path("crates/brynja-encoding-der/src/schema/read.rs")
SCHEMA_WRITE = Path("crates/brynja-encoding-der/src/schema/write.rs")
SCHEMA_SECRET = Path("crates/brynja-encoding-der/src/schema/secret.rs")
ASSOCIATED = Path("crates/brynja-encoding-der/src/schema/associated.rs")
DURATION = Path("crates/brynja-encoding-der/src/asn1/basic/duration.rs")
GENERAL_TIME = Path("crates/brynja-encoding-der/src/asn1/basic/general_time.rs")
PROFILE = Path("crates/brynja-encoding-der/src/asn1/basic/profile.rs")
GENERAL_DATE = Path("crates/brynja-encoding-der/src/asn1/basic/general_time/date.rs")
INTERVAL = Path("crates/brynja-encoding-der/src/asn1/basic/general_time/interval.rs")
REGISTERED = Path("crates/brynja-encoding-der/src/asn1/basic/registered.rs")
GRAPHICS = Path("crates/brynja-encoding-der/src/asn1/basic/registered/graphics.rs")
GREEK = Path("crates/brynja-encoding-der/src/asn1/basic/registered/greek.rs")
BLISS = Path("crates/brynja-encoding-der/src/asn1/basic/registered/bliss.rs")
STACKS = Path("crates/brynja-encoding-der/src/asn1/basic/registered/stacks.rs")
C0 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/c0.rs")
C1 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/c1.rs")
C1_AREAS = Path("crates/brynja-encoding-der/src/asn1/basic/registered/c1/areas.rs")
DEFINITION = Path("crates/brynja-encoding-der/src/asn1/basic/registered/definition.rs")
INVOCATION = Path("crates/brynja-encoding-der/src/asn1/basic/registered/invocation.rs")
G1 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/g1.rs")
IR73 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir73.rs")
IR77 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir77.rs")
IR107 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir107.rs")
IR108 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir108.rs")
IR108_REGISTERS = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir108/registers.rs")
IR108_TEXT = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir108/registers/text.rs")
IR108_MACROS = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir108/macros.rs")
IR108_RESET = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir108/reset.rs")
IR108_WIRE = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir108/wire.rs")
MULTIBYTE = Path("crates/brynja-encoding-der/src/asn1/basic/registered/multibyte.rs")
BASIC_PROOFS = Path("crates/brynja-encoding-der/src/asn1/basic/proofs.rs")
REAL = Path("crates/brynja-encoding-der/src/asn1/basic/real.rs")
IRI = Path("crates/brynja-encoding-der/src/asn1/basic/iri.rs")
IRI_TABLE = Path("crates/brynja-encoding-der/src/asn1/basic/iri/repertoire.rs")
TEXT = Path("crates/brynja-encoding-der/src/asn1/basic/text.rs")
TEXT_TABLE = Path("crates/brynja-encoding-der/src/asn1/basic/text/repertoire.rs")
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
    SCHEMA,
    SCHEMA_READ,
    SCHEMA_WRITE,
    SCHEMA_SECRET,
    ASSOCIATED,
    DURATION,
    GENERAL_TIME,
    PROFILE,
    GENERAL_DATE,
    INTERVAL,
    REGISTERED,
    GRAPHICS,
    GREEK,
    BLISS,
    STACKS,
    C0,
    C1,
    C1_AREAS,
    DEFINITION,
    INVOCATION,
    G1,
    IR73,
    IR77,
    IR107,
    IR108,
    IR108_REGISTERS,
    IR108_TEXT,
    IR108_MACROS,
    IR108_RESET,
    IR108_WIRE,
    MULTIBYTE,
    BASIC_PROOFS,
    REAL,
    IRI,
    IRI_TABLE,
    TEXT,
    TEXT_TABLE,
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
    BASIC: "637ba0d6bce4936b67a4f500bb08f1cc8c3b0d8f03a7a37d140ddcdc8eff5dec",
    SCHEMA: "732ea472e982744c6dd317d596ba43fd99e6aa1d28989968ca25e43fb270d678",
    SCHEMA_READ: "417e897edd6778ccce1d78069b032dbf709d7fb055d559c3ee78455dd4bb9f38",
    SCHEMA_WRITE: "7db4462daa84eaed2e6aef41e86c899c5ed377eaadee559eca4deca9fc21bed5",
    SCHEMA_SECRET: "ca9062f5ed8177be2a24b2ddb94c665514ce174ec5882ed5a1f498f6e978d43b",
    ASSOCIATED: "8335a48485e2259a475e0bff57306ed3809c092bec637a8872b3086f5cae4b5a",
    REGISTERED: "17f9a42ff023991193ca76b583a43c6ba416f6d2850ac0ebeb63fb9543241a4b",
    GRAPHICS: "072796e1b4e669c562ce6557685ce8d427039d1cedef021ca15419d8585ad4bc",
    GREEK: "fe7b731dd4a3bf219009e5245a14fbcea2a1df5c7380a744a58187624e0b60fc",
    BLISS: "8f54237e9f332d0d4b9cfc95d57b6fa9cebeed8692108de6efcdfefcb9d73074",
    STACKS: "fe0788ea0d1fbce88bec940c43499d4134db2d737946d481338f32c0ebd2f421",
    C1: "5ed2d465d6f8bbdb83d7e1798a76ecd25c5bfa2e1f42074d4a38bbbbf5d6cf92",
    C1_AREAS: "108efd718da55220442b7497439b11339c55382fe9afb64e4ccf57ea19ef58ad",
    DEFINITION: "1ba6830185166837a8553d12904901412d7c499516e6ffaed89406bdfed3266f",
    INVOCATION: "49632af177e24363f4376d41b9df51bd06e41b7229146d33175dded549d58ff6",
    IR77: "dcf1959197f9baefa6373e6db7024390e97be0036757290be34d0a4da5360ccd",
    IR107: "c322dbbc779409ccc3de3d2c81486748f625813d386d9a9e8b757c2fae1142c4",
    C0: "ae45f1c7ff71fd9589fbad725527d29d00b53af1196db4fd1ed07fa7166d7d24",
    IR108: "7e6defde939770dbb8637133b11d9c0609bafc820ad76ec737134615a5b7ba7e",
    IR108_REGISTERS: "06291b924b0af56628c74e484107c6eff58e17ce60f97a14330f1e263483797b",
    IR108_TEXT: "2169b264a7f57aaf4545b84048489a54fd11ef0c926718255be02aca6a86c430",
    IR108_MACROS: "396fcccb18529adda9012a3fc342f99d6836bd88aee412d19350b10fb02dd425",
    IR108_RESET: "61025ecaf8657af1cdcec23e1ae40c2959f4ec45599e9b5cba96293c0b7d755c",
    IR108_WIRE: "405602bcb45c9500c2f6d675e52942979d4637d11c64b32fc80ffa983359f6b4",
    IR73: "dbcf891146720fb8d04920b40dde91566d23b68fc70923ca81379e0394c07962",
    MULTIBYTE: "c4e92f758d6689d99f0e58e0feac756b4eb9a6e395095d4127d317370c790b8d",
    G1: "a11564185eb099a5b2c7b204db18706b64e1d621f15857270e4f62800ed3dc2c",
    GENERAL_TIME: "a85fd77b7f20a84a6e52144341fb04e3a49938d4f5a34e1eac91505d6db70124",
    PROFILE: "3b7ea860b8d35fc773260325ab72fd05e1dafabcbb854d7fa9410f877da07118",
    GENERAL_DATE: "7cfe18c07cc3a8976dfd68d8c4111aa5abe69d0636e6b1df162f13bc9d5d235f",
    INTERVAL: "93248ce9ae5b2ef6134b0ccde9ca48254b9009bcdc239882878445c28397b76b",
    DURATION: "89cabeb33326ee1a936e006410270a8a370a6f2090f4069417178f4ae85c5233",
    IRI: "9fabc2f69e4793d7306f6d4cb190ba1a8c70004bc1c02f408f712d27a7f068cb",
    IRI_TABLE: "a42559bacaa23921587d1802fb1be6d2a80c74882d2db2e22d2d93bd830ebe64",
    TEXT: "7d632fa049030d7ae7772aed8f1af8568c15efe071c180c373cb97845e081632",
    TEXT_TABLE: "9efb5a77ace78e6caa1205853432560c805936ff96bb1bb2fcce0af523972ed3",
    REAL: "3f5549960068a9f5afcb7ff850195d474b398792228149c40f1e09bb21e1925f",
    BASIC_PROOFS: "da7465d50a5ce4a0b8eec6a8d1420c1c9b8ef3fe3699d5d70e859e144e9c07b1",
    BIT_STRING: "bd06c8b24f3b9eeebea4cfc57a76c992c3861c80057ba3703e4f49cdffac3538",
    CONSTRUCTED: "2cb44f57ceb5404e3caacd92d76c5f2bd1ba22e285cb8e973aa2b7591a9075fc",
    ERROR: "2264d4ad77fc29ac8c81e144ada54fe7de306abb744d4f5fb6198676c8a55340",
    INTEGER: "e096e93507953ce5da2cf8a2e6309b6dd9173e3152b093a648cd32ae55fb36c8",
    OID: "6d38ad8b5c9d9bb5f369a7072cf1433984a13cbf7ff8485b0de49d7b39807253",
    STRING: "45f25537bed77dda3c239008045c8970c7f20ef817372faf73cb09fedf8286f9",
    TIME: "768a6498d0680e3b082bf807d6f0e158c0cc8731b1e6d0170c7f67806e08cdc8",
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
