"""Check Cargo archive listings; repository tests remain separate from downloads.

Migrated crates retain all src Rust modules (including cfg(test) modules).
Unpublished test-support packages are not silently trimmed by this check.
This checks content, not publication approval.
"""
from pathlib import Path, PurePosixPath
import sys
import tomllib

REQUIRED = {"Cargo.toml", "LICENSE-APACHE", "LICENSE-MIT", "README.md", "src/lib.rs"}
METADATA = (REQUIRED - {"src/lib.rs"}) | {"Cargo.lock", "Cargo.toml.orig", ".cargo_vcs_info.json"}
SOURCE_INCLUDE = ["Cargo.toml", "LICENSE-APACHE", "LICENSE-MIT", "README.md", "src/**/*.rs"]
BER_CONTRACTS = [
    "tests/framing.rs", "tests/values.rs", "tests/strings.rs", "tests/schema.rs",
    "tests/associated.rs", "tests/stream.rs", "tests/temporal.rs", "tests/tags.rs",
    "tests/write_framing.rs", "tests/write_values.rs", "tests/write_schema.rs",
    "tests/write_stream.rs", "tests/write_secret.rs", "tests/encode/mod.rs",
]
CER_CONTRACTS = [
    "tests/framing.rs", "tests/values.rs", "tests/strings.rs", "tests/schema.rs",
    "tests/associated.rs", "tests/stream.rs",
    "tests/write_values.rs", "tests/write_schema.rs", "tests/write_stream.rs", "tests/write_secret.rs",
    "tests/write_sequence.rs",
]
CODEC_CONTRACTS = {
    "brynja-encoding-asn1": ["tests/contents.rs"],
    "brynja-encoding-ber": BER_CONTRACTS,
    "brynja-encoding-cer": CER_CONTRACTS,
}
AES_VECTOR_FILES = {
    f"tests/fixtures/aes{bits}/{filename}"
    for bits in (128, 192, 256)
    for filename in ("README.md", *(f"ECB{kind}{bits}.rsp" for kind in
                                   ("GFSbox", "KeySbox", "VarKey", "VarTxt")))
}
MIGRATED = {
    "brynja-cipher-chacha", "brynja-cipher-aes", "brynja-universal-hash-ghash", "brynja-aead-gcm",
    "brynja-core", "brynja-crypto-cpu-std", "brynja-pki", "brynja-protocol",
    "brynja-sanitization", "brynja-hash-sha2", "brynja-hash-sha3",
    "brynja-mac-kmac", "brynja-mac-hmac", "brynja-hash-tuple",
    "brynja-legacy-sha1", "brynja-legacy-sha1-std", "brynja-legacy-md5",
    "brynja-legacy-md5-std", "brynja-hash-parallel", "brynja-hash-parallel-std",
}
HOSTED = {"brynja-crypto-cpu-std", "brynja-legacy-sha1-std",
          "brynja-legacy-md5-std", "brynja-hash-parallel-std"}
REPOSITORY_ONLY = {"rfc", "references", "security", "assurance", "release-reports"}


def require(condition, message):
    if not condition:
        raise ValueError("package contents: " + message)


def validate(package, members, sources=()):
    members = list(members)
    require(len(members) == len(set(members)), "duplicate archive member")
    require(REQUIRED <= set(members), "required metadata or library missing")
    if package.get("publish") is not False:
        tests = {name for name in members if name.startswith("tests/")}
        if package["name"] == "brynja-legacy-hkdf":
            tests -= {"tests/derivation.rs"}
        elif package["name"] in CODEC_CONTRACTS:
            shared = package["name"] == "brynja-encoding-asn1"
            contracts = CODEC_CONTRACTS[package["name"]]
            extras = ["LICENSE-UNICODE", *contracts] if shared else contracts
            require(package.get("include") == [*SOURCE_INCLUDE, *extras] and "exclude" not in package,
                    "codec manifest must list its exact contents")
            require(tests == set(contracts) and set(extras) <= set(members),
                    "missing or unexpected codec tests or license")
            require(all(name in METADATA or name in extras or (name.startswith("src/") and name.endswith(".rs"))
                        for name in members), "unexpected codec archive member")
            require(set(sources) <= set(members), "Rust source missing from codec archive")
            tests = set()
        elif package["name"] == "brynja-encoding-der":
            contract = "tests/reader_contract.rs"
            notice = "LICENSE-UNICODE"
            expected = [*SOURCE_INCLUDE, notice, contract]
            expected.insert(expected.index("README.md") + 1, "REFERENCE.md")
            require(package.get("include") == expected and "exclude" not in package,
                    "DER manifest must name the exact reader contract")
            require(tests == {contract}, "DER archive must contain exactly the reader contract test")
            require(notice in members, "DER Unicode data license missing")
            require("REFERENCE.md" in members, "DER encoding reference missing")
            require(all(name in METADATA or name in (contract, notice, "REFERENCE.md") or (name.startswith("src/") and name.endswith(".rs"))
                        for name in members), "unexpected DER archive member")
            require(set(sources) <= set(members), "Rust source missing from DER archive")
            tests = set()
        elif package["name"] == "brynja-mac-poly1305":
            require(tests == {"tests/vectors.rs", "tests/data/rfc8439.tsv"},
                    "Poly1305 archive must contain its reviewed vectors and regression tests")
            tests = set()
        elif package["name"] == "brynja-crypto":
            tests = {name for name in tests - AES_VECTOR_FILES if not name.endswith(".rs")}
        require(not tests,
                "standalone tests belong in the repository, not published archives")
    for name in members:
        path = PurePosixPath(name)
        require(name and not path.is_absolute() and ".." not in path.parts
                and "\\" not in name and path.as_posix() == name,
                "non-canonical archive path: " + name)
        require(not REPOSITORY_ONLY.intersection(path.parts), "repository-only material: " + name)
    if package["name"] in MIGRATED:
        require(package.get("include") == SOURCE_INCLUDE and "exclude" not in package,
                "source/metadata allowlist changed")
        require(all(name in METADATA or (name.startswith("src/") and name.endswith(".rs"))
                    for name in members), "standalone fixture or non-source member in lean archive")
        require(set(sources) <= set(members), "Rust source missing from archive")


def check(manifest, members):
    package = tomllib.loads(manifest.read_text())["package"]
    sources = [path.relative_to(manifest.parent).as_posix()
               for path in (manifest.parent / "src").rglob("*.rs")]
    validate(package, members, sources)
    if package["name"] in {"brynja-crypto", "brynja-legacy-hkdf"}:
        expected = ({"tests/derivation.rs"} if package["name"] == "brynja-legacy-hkdf" else
                    AES_VECTOR_FILES | {p.relative_to(manifest.parent).as_posix()
                                        for p in (manifest.parent / "tests").rglob("*.rs")})
        require(expected == {p for p in members if p.startswith("tests/")},
                "archive differs from reviewed standalone tests and fixtures")


if __name__ == "__main__":
    check(Path(sys.argv[1]), sys.stdin.read().splitlines())
