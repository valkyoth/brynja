#!/usr/bin/env python3
"""Fail closed when README independent-review status is absent or overstated."""

from __future__ import annotations

import re
import sys
from pathlib import Path


HEADING = "## Cryptography Verification Status"
ROOT_READMES = (Path("README.md"), Path("crates/brynja/README.md"))
ROOT_ROWS = (
    "| cSHAKE128 and cSHAKE256 | ✅ Implemented | `brynja-hash-sha3` | ❌ Not independently verified |",
    "| Raw AES-128/192/256 single blocks | ✅ Implemented | `brynja-cipher-aes` | ❌ Not independently verified |",
    "| AES external-key adapter contracts (no device driver) | ✅ Implemented | `brynja-cipher-aes` | ❌ Not independently verified |",
    "| Raw IETF ChaCha20 (RFC 8439) | ✅ Implemented | `brynja-cipher-chacha` | ❌ Not independently verified |",
    "| GHASH over pre-framed blocks (not a MAC) | ✅ Implemented | `brynja-universal-hash-ghash` | ❌ Not independently verified |",
    "| Detached AES-GCM (AES-128/192/256) | ✅ Implemented | `brynja-aead-gcm` | ❌ Not independently verified |",
    "| GMAC authentication (AES-128/192/256) | ✅ Implemented | `brynja-aead-gcm` | ❌ Not independently verified |",
    "| One-time Poly1305 (RFC 8439) | ✅ Implemented | `brynja-mac-poly1305` | ❌ Not independently verified |",
    "| Detached ChaCha20-Poly1305 (RFC 8439) | ✅ Implemented | `brynja-aead-chacha20poly1305` | ❌ Not independently verified |",
    "| HKDF Extract/Expand (SHA3-224/256/384/512 and all six named SHA-2 identities) | ✅ Implemented | `brynja-crypto` | ❌ Not independently verified |",
    "| TLS 1.3 HKDF label framing (six named SHA-2 identities only) | ✅ Implemented | `brynja-crypto` | ❌ Not independently verified |",
    "| Legacy HKDF-SHA-1 (explicit acknowledgement) | ✅ Implemented | `brynja-legacy-hkdf` | ❌ Not independently verified |",
    "| HMAC over modern SHA-2/SHA-3 | ✅ Fully implemented | `brynja-mac-hmac` | ❌ Not independently verified |",
    "| HMAC over legacy MD5/SHA-1 | ✅ Fully implemented | `brynja-legacy-hmac` | ❌ Not independently verified |",
    "| Hosted legacy HMAC | ✅ Implemented | `brynja-legacy-hmac-std` | ❌ Not independently verified |",
    "| SHA-2 | ✅ Fully implemented | `brynja-hash-sha2` | ❌ Not independently verified |",
    "| SHA-3/SHAKE | ✅ Fully implemented | `brynja-hash-sha3` | ❌ Not independently verified |",
    "| TupleHash/TupleHashXOF | ✅ Fully implemented | `brynja-hash-tuple` | ❌ Not independently verified |",
    "| ParallelHash/ParallelHashXOF | ✅ Fully implemented | `brynja-hash-parallel` | ❌ Not independently verified |",
    "| SP 800-185 family | ✅ Fully implemented | `brynja-hash-sha3`, `brynja-mac-kmac`, `brynja-hash-tuple`, `brynja-hash-parallel` | ❌ Not independently verified |",
    "| KMAC/KMACXOF | ✅ Fully implemented | `brynja-mac-kmac` | ❌ Not independently verified |",
    "| SHA-1 | ✅ Fully implemented | `brynja-legacy-sha1` | ❌ Not independently verified |",
    "| MD5 | ✅ Fully implemented | `brynja-legacy-md5` | ❌ Not independently verified |",
    "| TLS and DTLS record-envelope parsing and encoding | ✅ Implemented | `brynja-protocol` | ❌ Not independently verified |",
    "| Strict DER reading, typed writing, explicit schemas and opt-in guarded output | ✅ Implemented | `brynja-encoding-der` | ❌ Not independently verified |",
    "| DER compatibility reader and admitted canonical ASN.1 values | ✅ Implemented | `brynja-pki` | ❌ Not independently verified |",
    "| Shared ASN.1 identifiers, primitive checks and character repertoires | ✅ Implemented | `brynja-encoding-asn1` | ❌ Not independently verified |",
    "| Linked ASN.1 type descriptors, tag defaults and recursive references | ✅ Implemented | `brynja-encoding-asn1-schema` (unpublished) | ❌ Not independently verified |",
    "| BER framing, typed codecs, public streams and opt-in guarded binary output | ✅ Implemented | `brynja-encoding-ber` | ❌ Not independently verified |",
    "| CER reading, canonical writing, public streams and opt-in guarded binary output | ✅ Implemented | `brynja-encoding-cer` | ❌ Not independently verified |",
    "| Fixed-width constant-time operations and secret-region lifecycle | ✅ Implemented | `brynja-core` | ❌ Not independently verified |",
    "| Fixed-size secret ownership and explicit sanitization adapter | ✅ Implemented | `brynja-core`, `brynja-sanitization` | ❌ Not independently verified |",
    "| FIPS 140-3 cryptographic module | ❌ Not implemented | Future `brynja-fips-module`, `brynja-fips` | ❌ Not FIPS validated |",
)
COMPONENT_DOCUMENT = Path("docs/VERIFICATION_STATUS.md")
COMPONENT_ROWS = (
    "| `brynja` | Modern façade with explicitly selected codec and cryptographic features; no working TLS client or server | ❌ Not independently verified |",
    "| `brynja-hash-core` | Shared fixed-output hash interfaces | ❌ Not independently verified |",
    "| `brynja-core` | Constant-time operations plus provider, CPU-backend, entropy, secure-random, clock, pending-operation, FIPS-aware state, and mandatory security-outcome contracts | ❌ Not verified |",
    "| `brynja-hash-sha2` | All six fully implemented FIPS 180-4 ordinary and hardened byte-oriented and canonical arbitrary-bit SHA-2 algorithms with forced optional ordinary CPU candidate APIs, compiler-resistant cleanup evidence, and combined package-external acceptance | ❌ Not verified |",
    "| `brynja-hash-sha3` | All six fully implemented FIPS 202 ordinary/hardened byte and arbitrary-bit functions plus complete SP 800-185 encodings and cSHAKE128/cSHAKE256 ordinary/hardened byte and arbitrary-bit APIs; hardened owners classify public versus typed-secret output | ❌ Not verified |",
    "| `brynja-mac-kmac` | Complete KMAC128/KMAC256 and KMACXOF128/KMACXOF256 with strength-only default APIs, feature-gated exact conformance, hardened in-place source clearing, typed output, and constant-time tag verification | ❌ Not independently verified |",
    "| `brynja-hash-tuple` | Complete TupleHash128/TupleHash256 and TupleHashXOF128/TupleHashXOF256 with structural whole or exact-length streamed items, arbitrary-bit inputs and outputs, and ordinary or hardened ownership | ❌ Not independently verified |",
    "| `brynja-hash-parallel` | Complete ParallelHash128/ParallelHash256 and ParallelHashXOF128/ParallelHashXOF256 with allocation-free sequential streaming, arbitrary-bit input/output, hardened ownership, and ordered caller-scheduled leaves | ❌ Not independently verified |",
    "| `brynja-hash-parallel-std` | Optional zero-dependency worker/leaf-budgeted native-thread executor with one fail-closed operation at a time per executor, reusable worker-sized storage, and fallible scoped launch over the portable leaf-job and ordered-collector API | ❌ Not independently verified; excluded from FIPS boundaries |",
    "| `brynja-mac-hmac` | Modern HMAC over SHA-2 and SHA-3 | ❌ Not independently verified |",
    "| `brynja-mac-poly1305` | One-time Poly1305 authenticator with explicit portable and accelerated owners | ❌ Not independently verified |",
    "| `brynja-cipher-chacha` | Raw IETF ChaCha20 stream cipher; no authentication | ❌ Not independently verified |",
    "| `brynja-aead-chacha20poly1305` | Detached RFC 8439 ChaCha20-Poly1305 sealing and opening | ❌ Not independently verified |",
    "| `brynja-cipher-aes` | Raw AES-128/192/256 blocks and external-key adapter contracts | ❌ Not independently verified |",
    "| `brynja-universal-hash-ghash` | GHASH on pre-framed blocks, not a standalone MAC | ❌ Not independently verified |",
    "| `brynja-aead-gcm` | AES-GCM detached sealing and opening, plus GMAC authentication | ❌ Not independently verified |",
    "| Future `brynja-mac-*` | Other reusable MACs | ❌ Not implemented or verified |",
    "| `brynja-crypto` | Composition and provider contracts, hash and MAC re-exports, cipher and AEAD routes, generic HKDF-SHA-2/SHA-3 and SHA-2-only TLS labels; no RSA or ECC | ❌ Not verified |",
    "| `brynja-crypto-cpu` | Explicit hash, AES, GHASH, ChaCha20 and Poly1305 kernels with target-specific admission. Dedicated x86 SHA-512 has emulated development evidence only; RISC-V Keccak remains scalar-only | ❌ Not independently verified; dedicated x86 SHA-512 native qualification absent |",
    "| `brynja-crypto-cpu-std` | Hosted CPU detection and explicit execution, protected and resident profiles. RISC-V auto-detection disabled; no blanket acceleration qualification | ❌ Not independently verified |",
    "| `brynja-encoding-asn1` | Shared identifiers, primitive checks, character repertoires and time syntax; not an ASN.1 compiler | ❌ Not independently verified |",
    "| `brynja-encoding-asn1-schema` | Standalone type model and bounded linker; no codec dispatch or source compiler | ❌ Not independently verified |",
    "| `brynja-encoding-der` | Strict DER reader, typed and schema-aware writer and opt-in guarded output | ❌ Not independently verified |",
    "| `brynja-encoding-ber` | Bounded BER framing, typed codecs, schema support, public streams and opt-in guarded binary output | ❌ Not independently verified |",
    "| `brynja-encoding-cer` | Canonical CER reading and writing, public streams and opt-in guarded binary output | ❌ Not independently verified |",
    "| `brynja-math-fixed` | Unpublished fixed-width arithmetic and modular exponentiation, not an RSA implementation | ❌ Not independently verified |",
    "| `brynja-math-prime-field` | Unpublished arithmetic on public field elements and scalars, not a key exchange | ❌ Not independently verified |",
    "| `brynja-platform` | Planned platform adapters; boundary only | ❌ Not independently verified |",
    "| `brynja-pki` | Compatibility DER and primitive readers. X.509 validation, path building and revocation are not implemented | ❌ Not verified |",
    "| `brynja-protocol` | Shared TLS and DTLS record-envelope parsing and encoding | ❌ Not verified |",
    "| `brynja-tls` | Planned modern TLS routing; boundary only | ❌ Not verified |",
    "| `brynja-tls12` | Planned TLS 1.2 engine; boundary only | ❌ Not verified |",
    "| `brynja-tls13` / `brynja-tls13-handshake` | Planned TLS 1.3 record and handshake engines; boundaries only | ❌ Not verified |",
    "| `brynja-quic-tls` | Planned QUIC/TLS handshake integration; boundary only | ❌ Not verified |",
    "| `brynja-dtls` | Planned DTLS engines; boundary only | ❌ Not verified |",
    "| Future `brynja-openpgp-core` / `brynja-openpgp-armor` / `brynja-openpgp` | RFC 9580 packet, armor, certificate, key, signature, encryption, compression, and message processing | ❌ Not implemented or verified |",
    "| Future `brynja-openpgp-legacy` | Explicitly isolated deprecated OpenPGP read, decrypt, or verify compatibility | ❌ Not implemented or verified |",
    "| `brynja-legacy-hmac` | Explicit legacy HMAC over MD5 or SHA-1 | ❌ Not independently verified |",
    "| `brynja-legacy-hmac-std` | Opt-in hosted legacy HMAC owners | ❌ Not independently verified |",
    "| `brynja-legacy-hkdf` | Explicit historical HKDF-SHA-1 compatibility | ❌ Not independently verified |",
    "| `brynja-legacy-sha1` | Portable ordinary/hardened byte/bit SHA-1; collision-broken legacy compatibility | ❌ Not verified |",
    "| `brynja-legacy-md5-std` | Default-off ordinary and hardened hosted MD5 batch SIMD; separate protected compiled sessions | ❌ Not independently verified |",
    "| `brynja-legacy-sha1-std` | Opt-in hosted ordinary and hardened SHA-1, protected and Apple Silicon resident session profiles | ❌ Not independently verified |",
    "| `brynja-legacy-md5` | Portable ordinary/hardened byte/bit MD5; collision-broken legacy compatibility | ❌ Not verified |",
    "| `brynja-sanitization` | Fixed-size secret ownership and explicit Brynja-region copies | ❌ Not verified |",
    "| `brynja-strict` | Strict-only protected modern sessions; no ordinary, raw or legacy exports; fail-closed resource admission | ❌ Not independently verified; qualification pending |",
    "| `brynja-legacy` / `brynja-legacy-tls10` / `brynja-legacy-tls11` | Unpublished legacy façade and TLS 1.0/1.1 boundaries, not protocol engines | ❌ Not independently verified |",
    "| `brynja-legacy-ssl2` / `brynja-legacy-ssl3` / `brynja-legacy-wtls` | Unpublished SSL and WTLS boundaries | ❌ Not independently verified |",
    "| `brynja-legacy-pct` / `brynja-legacy-snp` | Unpublished PCT and SNP boundaries | ❌ Not independently verified |",
    "| `brynja-interop` / `brynja-proofs` / `brynja-test-support` / `brynja-xtask` | Repository-only interoperability, proof, test and maintenance packages | ❌ Not independently verified |",
    "| `brynja-research-ssl1` | Unpublished SSL 1.0 research boundary, not a production protocol | ❌ Not verified |",
    "| Future `brynja-fips-module` / `brynja-fips` | FIPS 140-3 cryptographic module and policy boundary | ❌ Not FIPS validated |",
)
from crate_status_rows import ROWS as CRATE_ROWS
VERIFIED = re.compile(
    r"^✅ Independently verified by [^[]+ — \[[^]]+\]\([^)]+\)$"
)


class VerificationStatusError(RuntimeError):
    """A verification-status document is missing or makes an unsafe claim."""


def section_from(text: str) -> str:
    if text.count(HEADING) != 1:
        raise VerificationStatusError("verification-status heading must occur once")
    section = text.split(HEADING, 1)[1]
    return section.split("\n## ", 1)[0]


def validate_checkmarks(section: str) -> None:
    for line in section.splitlines():
        if not line.startswith("|") or "✅" not in line:
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) not in (3, 4):
            raise VerificationStatusError("status tables must have three or four columns")
        if "✅" in cells[0]:
            raise VerificationStatusError("✅ is forbidden in the capability name")
        if "✅" in cells[1] and cells[1] not in (
            "✅ Implemented",
            "✅ Fully implemented",
        ):
            raise VerificationStatusError(
                "implemented ✅ must be exactly: ✅ Implemented or ✅ Fully implemented"
            )
        if len(cells) == 4 and "✅" in cells[2]:
            raise VerificationStatusError("✅ is forbidden in the owning-crate column")
        if "✅" in cells[-1] and not VERIFIED.fullmatch(cells[-1]):
            raise VerificationStatusError(
                "✅ requires a named independent reviewer and linked evidence"
            )


def validate_document(path: Path, text: str, required_rows: tuple[str, ...]) -> None:
    try:
        section = section_from(text)
        prose = " ".join(section.split())
        for phrase in (
            "named independent reviewer",
            "tests",
            "CI",
            "Kani",
            "Miri",
            "fuzzing",
            "pentest",
            "independent",
        ):
            if phrase not in prose:
                raise VerificationStatusError(f"missing disclaimer phrase: {phrase}")
        if path in ROOT_READMES:
            for phrase in (
                "concrete public capabilities",
                "complete public API",
                "does not mean independently verified",
                "component verification status",
                "FIPS validation is a separate official claim",
                "no FIPS 140-3 validation",
                "certificate-bound operational-environment claim",
                "Implementation completion does not authorize publication or imply platform qualification.",
            ):
                if phrase not in prose:
                    raise VerificationStatusError(
                        f"missing FIPS disclaimer phrase: {phrase}"
                    )
        lines = section.splitlines()
        for row in required_rows:
            if lines.count(row) != 1:
                raise VerificationStatusError(f"missing or repeated required status row: {row}")
        validate_checkmarks(section)
    except VerificationStatusError as error:
        raise VerificationStatusError(f"{path}: {error}") from error


def validate_component_document(path: Path, text: str) -> None:
    try:
        prose = " ".join(text.split())
        for phrase in (
            "crate-level assurance inventory",
            "does not claim",
            "consumer-usable cryptographic capability",
            "named independent reviewer",
            "no FIPS 140-3 validation",
        ):
            if phrase not in prose:
                raise VerificationStatusError(
                    f"missing component-inventory phrase: {phrase}"
                )
        completion = (
            "combined v0.24.11 cross-family acceptance has passed. Both "
            "expanded families are therefore **Fully implemented**"
        )
        if completion not in prose:
            raise VerificationStatusError(
                "missing completed SHA-2/SHA-3 cross-family acceptance status"
            )
        for stale in (
            "combined cross-backend acceptance remains pending through v0.24.11",
            "both expanded families therefore remain **In progress**",
        ):
            if stale in prose:
                raise VerificationStatusError(
                    f"stale SHA-2/SHA-3 acceptance status: {stale}"
                )
        lines = text.splitlines()
        for row in COMPONENT_ROWS:
            if lines.count(row) != 1:
                raise VerificationStatusError(
                    f"missing or repeated component-inventory row: {row}"
                )
        validate_checkmarks(text)
    except VerificationStatusError as error:
        raise VerificationStatusError(f"{path}: {error}") from error


def validate_support_document(path: Path, text: str) -> None:
    try:
        section = section_from(text)
        prose = " ".join(section.split())
        for phrase in (
            "does not implement cryptographic or protocol code",
            "named independent reviewer",
            "linked review evidence",
        ):
            if phrase not in prose:
                raise VerificationStatusError(f"missing support note: {phrase}")
        validate_checkmarks(section)
    except VerificationStatusError as error:
        raise VerificationStatusError(f"{path}: {error}") from error


def validate_readme_split(root_readme: bytes, crate_readme: bytes) -> None:
    if root_readme == crate_readme:
        raise VerificationStatusError(
            "GitHub and crates.io READMEs must remain purpose-specific"
        )
    # Documentation length is an editorial choice, not a security criterion.
    # Claim accuracy, required warnings and purpose-specific content still apply.


def validate_crate_document(path: Path, text: str) -> None:
    """Bind concise tables to reviewed capabilities, without repeated walls of text."""
    section = section_from(text)
    rows = [line for line in section.splitlines() if line.startswith("|")]
    if len(rows) < 3 or rows[0] not in (
        "| Capability | Implemented | Independently verified |",
        "| Hash | Implemented | Independently verified |",
        "| Algorithm | Implemented | Independently verified |",
    ) or rows[1] != "| --- | --- | --- |":
        raise VerificationStatusError(f"{path}: missing capability/status table")
    expected = CRATE_ROWS.get(path.as_posix())
    if expected is None or rows[2:] != expected:
        raise VerificationStatusError(f"{path}: capability status changed; reopen review")
    for row in rows[2:]:
        cells = [cell.strip() for cell in row.strip("|").split("|")]
        if len(cells) != 3 or "✅" in cells[0]:
            raise VerificationStatusError(f"{path}: malformed capability row")
        if cells[-1] not in (
            "❌", "❌ No", "❌ Not independently verified",
            "❌ Not timing-qualified or independently verified", "Not applicable",
        ):
            raise VerificationStatusError(f"{path}: independent review claim is not admitted")


def check(root: Path) -> None:
    for path in ROOT_READMES:
        validate_document(path, (root / path).read_text(encoding="utf-8"), ROOT_ROWS)
    validate_component_document(
        COMPONENT_DOCUMENT,
        (root / COMPONENT_DOCUMENT).read_text(encoding="utf-8"),
    )
    expected = {path.parent.relative_to(root).as_posix() + "/README.md"
                for path in (root / "crates").glob("*/Cargo.toml")
                if path.parent.name != "brynja"}
    if set(CRATE_ROWS) != expected:
        raise VerificationStatusError("crate capability inventory differs from manifests")
    components = [
        name for row in COMPONENT_ROWS if not row.startswith("| Future ")
        for name in re.findall(r"`([\w-]+)`", row.split(" | ", 1)[0])
    ]
    if sorted(components) != sorted(["brynja", *(Path(p).parent.name for p in expected)]):
        raise VerificationStatusError("component inventory must cover each workspace crate once")
    for name in CRATE_ROWS:
        path = Path(name)
        validate_crate_document(path, (root / path).read_text(encoding="utf-8"))
    validate_readme_split(
        (root / ROOT_READMES[0]).read_bytes(),
        (root / ROOT_READMES[1]).read_bytes(),
    )


def main() -> int:
    root = Path(sys.argv[1]) if len(sys.argv) == 2 else Path(".")
    if len(sys.argv) > 2:
        print("usage: check-verification-status.py [repository-root]", file=sys.stderr)
        return 2
    try:
        check(root)
    except (OSError, VerificationStatusError) as error:
        print(error, file=sys.stderr)
        return 1
    print("cryptography verification status: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
