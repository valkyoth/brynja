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
FOUNDATION = Path("crates/brynja-encoding-asn1/src/lib.rs")
NUMBER = Path("crates/brynja-encoding-asn1/src/number.rs")
JIS = Path("crates/brynja-encoding-asn1/src/iso2022/jis.rs")
JIS_DATA = Path("crates/brynja-encoding-asn1/src/iso2022/controls/jis.rs")
ISO2022 = Path("crates/brynja-encoding-asn1/src/iso2022.rs")
REGISTER_RULES = Path("crates/brynja-encoding-asn1/src/iso2022/registered.rs")
CHARTS = Path("crates/brynja-encoding-asn1/src/iso2022/registered/charts.rs")
G1_CHART = Path("crates/brynja-encoding-asn1/src/iso2022/registered/g1.rs")
IDENTIFIER = Path("crates/brynja-encoding-asn1/src/identifier.rs")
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
GENERAL_DATE = Path("crates/brynja-encoding-asn1/src/time/date.rs")
INTERVAL = Path("crates/brynja-encoding-der/src/asn1/basic/general_time/interval.rs")
REGISTERED = Path("crates/brynja-encoding-der/src/asn1/basic/registered.rs")
GRAPHICS = Path("crates/brynja-encoding-asn1/src/iso2022/registered/graphics.rs")
GREEK = Path("crates/brynja-encoding-asn1/src/iso2022/registered/greek.rs")
BLISS = Path("crates/brynja-encoding-asn1/src/iso2022/registered/bliss.rs")
STACKS = Path("crates/brynja-encoding-asn1/src/iso2022/registered/stacks.rs")
C0 = Path("crates/brynja-encoding-asn1/src/iso2022/controls/c0.rs")
C1 = Path("crates/brynja-encoding-asn1/src/iso2022/controls/c1.rs")
C1_AREAS = Path("crates/brynja-encoding-asn1/src/iso2022/controls/c1/areas.rs")
DEFINITION = Path("crates/brynja-encoding-asn1/src/iso2022/controls/definition.rs")
INVOCATION = Path("crates/brynja-encoding-der/src/asn1/basic/registered/invocation.rs")
G1 = Path("crates/brynja-encoding-der/src/asn1/basic/registered/g1.rs")
IR73 = Path("crates/brynja-encoding-asn1/src/iso2022/registered/ir73.rs")
IR77 = Path("crates/brynja-encoding-asn1/src/iso2022/registered/ir77.rs")
IR107 = Path("crates/brynja-encoding-asn1/src/iso2022/registered/ir107.rs")
IR108 = Path("crates/brynja-encoding-asn1/src/iso2022/controls/ir108.rs")
IR108_REGISTERS = Path("crates/brynja-encoding-asn1/src/iso2022/controls/ir108/registers.rs")
IR108_TEXT = Path("crates/brynja-encoding-asn1/src/iso2022/controls/ir108/registers/text.rs")
IR108_MACROS = Path("crates/brynja-encoding-asn1/src/iso2022/controls/ir108/macros.rs")
IR108_RESET = Path("crates/brynja-encoding-asn1/src/iso2022/controls/ir108/reset.rs")
IR108_WIRE = Path("crates/brynja-encoding-asn1/src/iso2022/controls/ir108/wire.rs")
MULTIBYTE = Path("crates/brynja-encoding-asn1/src/iso2022/registered/multibyte.rs")
BASIC_PROOFS = Path("crates/brynja-encoding-der/src/asn1/basic/proofs.rs")
REAL = Path("crates/brynja-encoding-der/src/asn1/basic/real.rs")
IRI = Path("crates/brynja-encoding-asn1/src/iri.rs")
IRI_TABLE = Path("crates/brynja-encoding-asn1/src/iri/repertoire.rs")
TEXT = Path("crates/brynja-encoding-asn1/src/text.rs")
TEXT_TABLE = Path("crates/brynja-encoding-asn1/src/text/repertoire.rs")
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
CONTROL_SYNTAX = Path("crates/brynja-encoding-asn1/src/iso2022/controls.rs")
TIME_GRAMMAR = Path("crates/brynja-encoding-asn1/src/time.rs")
DURATION_GRAMMAR = Path("crates/brynja-encoding-asn1/src/time/duration.rs")
INTERVAL_GRAMMAR = Path("crates/brynja-encoding-asn1/src/time/interval.rs")
IR108_TESTS = Path("crates/brynja-encoding-der/src/asn1/basic/registered/ir108.rs")
SOURCES = (
    CONTROL_SYNTAX,
    TIME_GRAMMAR,
    DURATION_GRAMMAR,
    INTERVAL_GRAMMAR,
    IR108_TESTS,
    FOUNDATION,
    NUMBER,
    ISO2022,
    JIS,
    JIS_DATA,
    REGISTER_RULES,
    CHARTS,
    G1_CHART,
    IDENTIFIER,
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
    CONTROL_SYNTAX: "3c342ef50fbac48c51c0a5ebe978b4204481990f4b53e0c38e6e0c4bbd421225",
    TIME_GRAMMAR: "b89187e7be83a8b9967b2caf30e971f530d7afd0056998453881f9992eb3bca1",
    DURATION_GRAMMAR: "cc5b9e0f6e98fcdcef1fd5b3db44c9a540bb59788112a4abe037157c0e14dea4",
    INTERVAL_GRAMMAR: "a891bc773415f7fc358a48789d53dca7533a0f19995162e07344fac20bfea7e1",
    IR108_TESTS: "534af0d0cfbe8910b67ee027e67398a12818a884399246a3fdcee858624c75c1",
    FOUNDATION: "92341aa660e8ccd3406bee57bb18a2e780f73d1fb77cc95ba9c494fee854601f",
    NUMBER: "238f63eda4218027daeddbafd1813567e7fa86bd06086bd24ab3d787b3ae15bc",
    JIS: "039e8d90c6871bf25616a2e741f8ccdeb4420b0f8d936c8668a34e9d2f02fc85",
    JIS_DATA: "21cd1658ef7fcf2bde807e220ddb8e6de558f0e3a6ba4de5e816d253b361bc5b",
    ISO2022: "a5dc139d75ca45e783a1b62789fd9026d7bea5019c787819696de08a947ede1f",
    REGISTER_RULES: "99fdca8c30da855692469737238785b7327c4519a20a600a54d45a989a0b173e",
    CHARTS: "5304b874b2441953b2ff8305ba646d640e64f9951c87564f75265e28d81a24ce",
    G1_CHART: "5e133952116eadcd03c4f84986c20f8bf6328a83aebf208ff3ec174ddbef9a17",
    IDENTIFIER: "be5cdcde838c9007c0b73d2f3ff453b0a1f6ab45f787b43c7f2f043fe8b32bf3",
    LIB: "9c112442ef79295cb573c1167988e5d70b3fa099026b9aebc972d40e5d68bb31",
    ASN1: "29ce934648d631ecda008fbe941fc372ce4a1603bda0f61a9b2e2740a8a0262b",
    BASIC: "580957ec10801e21c99f6a24ae5e0a80b7494d4b4b7b882c72950cecdd74e339",
    SCHEMA: "732ea472e982744c6dd317d596ba43fd99e6aa1d28989968ca25e43fb270d678",
    SCHEMA_READ: "417e897edd6778ccce1d78069b032dbf709d7fb055d559c3ee78455dd4bb9f38",
    SCHEMA_WRITE: "7db4462daa84eaed2e6aef41e86c899c5ed377eaadee559eca4deca9fc21bed5",
    SCHEMA_SECRET: "ca9062f5ed8177be2a24b2ddb94c665514ce174ec5882ed5a1f498f6e978d43b",
    ASSOCIATED: "8335a48485e2259a475e0bff57306ed3809c092bec637a8872b3086f5cae4b5a",
    REGISTERED: "a5e040b1fb9891d80af6256f2be5262eeec6744dd8b4c17ca8e660e02c0c8068",
    GRAPHICS: "07c65e552de0af235e33732ba240700f5989268cd4b0a98b5519d95dd179e789",
    GREEK: "d60fd96daaa6ebeaf82ccd9b3667be18c3d2d1cb0a6255b6b3534c608eaec1e7",
    BLISS: "12c0fccdf84f9f573ef17adb194efa59f215db4116cfdf68bcafd324237e78b9",
    STACKS: "4eb64228e1fde0142de29766ca142350a23392596b1c3eedf44422cd0ebd765b",
    C1: "b2a033e1124de142fcc2e606955861c595b918f3b2519caddd2f0ecb8312c096",
    C1_AREAS: "734b0ca6ae3076bd63fcd7b9f205102fa57d1f6b56524ba2e50402dcc0f20603",
    DEFINITION: "ae6540c6683a644a347e34bf2d91bb955d42fcc46e8856823be32d3f3c29968c",
    INVOCATION: "8ee6a8fbfa60a0e8375d72117d88ed445208844c245fe0e6ca6f22204e1b613a",
    IR77: "9149a2e5eeefc161012143ecaae6ef670486e478b08e14d6b967e27d5ca8d8f6",
    IR107: "c855038c3fe50c8688fdb7786b7388bc43c4796082190b398c6ba1e4cf67e4be",
    C0: "cdc1f69f331a8a429ea34be669874c015bf86d6c5d7b29454a034d0b2e5ae783",
    IR108: "c443f16d1f89ccc1f00210cd730f7b819411420783260a85aeaad9ff439f5b30",
    IR108_REGISTERS: "89c8c1aa067a904595bd11be232def6c5c8daa14080c1688ae53c1166db1285e",
    IR108_TEXT: "3aedcde168dd56e923f5b139f76b339a58353bdf8e1e745beb1d2c4dde6a7741",
    IR108_MACROS: "3e3526340cfd3f54102ef5104907a9a8066061383bc059bf2c1388d29ee94489",
    IR108_RESET: "ff7cce0809fed211ea9bb30ce09b6341c51a07c01d96f17cc623c594b25a0559",
    IR108_WIRE: "b28dd0333bb4f69c49ed6ae3fa95baaf175995bb6d22bee21878adbf0434c373",
    IR73: "e54b76eaf06829a131a2f1ea7fda8bd10b1fe94166703e365a21f21ed40ea2d4",
    MULTIBYTE: "601270cea77ef4cf19907c59c5f5c0129864d7c80956b8861e5a963a32a7c1cf",
    G1: "b980de19a71046eefb351380d0ea5fe40614a83d8d8536cc0c35b8c2bed23164",
    GENERAL_TIME: "dc87d805cb9feadf6d4d7a4c091b39db7521499195efeec7d1abd76418134a1a",
    PROFILE: "f16b6995fd5f815129962509f4769fb604b4569e8c23314cca4af2d30dada1a5",
    GENERAL_DATE: "c6a4b7496cca75815a6187165e56adf075a8d7062e0d94aadcecd92b417fa8cc",
    INTERVAL: "f12332c651cfa5a472e457c260ff30180557be7a403c39507090cb9c5ba35145",
    DURATION: "81d3bdb94dbc4af3668b458cf78ec88475ce542fa3aec6f7039ad03afd394213",
    IRI: "64e07071e915b85b22b74076ad73a0c22e3b9dd19386e17935d9bd1fee6c17bb",
    IRI_TABLE: "a42559bacaa23921587d1802fb1be6d2a80c74882d2db2e22d2d93bd830ebe64",
    TEXT: "c74002024ed723b80d36540f6f8c853401873acda226900abb0dc860775b87b3",
    TEXT_TABLE: "9efb5a77ace78e6caa1205853432560c805936ff96bb1bb2fcce0af523972ed3",
    REAL: "3f5549960068a9f5afcb7ff850195d474b398792228149c40f1e09bb21e1925f",
    BASIC_PROOFS: "da7465d50a5ce4a0b8eec6a8d1420c1c9b8ef3fe3699d5d70e859e144e9c07b1",
    BIT_STRING: "bd06c8b24f3b9eeebea4cfc57a76c992c3861c80057ba3703e4f49cdffac3538",
    CONSTRUCTED: "2cb44f57ceb5404e3caacd92d76c5f2bd1ba22e285cb8e973aa2b7591a9075fc",
    ERROR: "2264d4ad77fc29ac8c81e144ada54fe7de306abb744d4f5fb6198676c8a55340",
    INTEGER: "e1df4560f34172ff0ff5806fad5652715ce0e8c181598d9c0400dbc3fd1d354a",
    OID: "3fe0e18a63c61c90ca472a17bdbbef5a72458db063a7fd6b38cc47d8bd5edc95",
    STRING: "6a02cfae19fd8fea8b6081e491b16c3783f0f5a9374870db37f9464162d1062a",
    TIME: "94482836ce4462b90656f209892654b5163dd56b46b4496b9c8cbcea361a9f6b",
    USEFUL_TIME: "47c78577ab078f49a4b278234b5e1793db542a2fdc5b14a11bfd0bcfc057d6d1",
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
    declaration = "#![forbid(unsafe_code)]"
    if declaration not in sources[FOUNDATION][1].splitlines():
        fail("shared ASN.1 crate must forbid unsafe code")
    all_code = "\n".join(
        line for path, (_text, code) in sources.items() for line in code.splitlines()
        if path != FOUNDATION or line != declaration
    )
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

    integer = sources[INTEGER][1] + sources[NUMBER][1]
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

    oid = sources[OID][1] + sources[NUMBER][1]
    for token in (
        "pub struct ObjectIdentifier<'input>",
        "if first == 0x80",
        "checked_mul(128)",
        "octet & 0x80 == 0",
        "pub struct ObjectIdentifierArcs<'input>",
    ):
        require(oid, token, "OBJECT IDENTIFIER")

    string = sources[STRING][1] + sources[TEXT][1]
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

    time = sources[TIME][1] + sources[TIME_GRAMMAR][1]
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
