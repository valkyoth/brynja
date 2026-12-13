"""Source ledger snapshot, transport and parsing fixtures."""

from __future__ import annotations

import copy
import importlib.util
import json
import tempfile
from pathlib import Path

import standards_lib as lib

SPEC = importlib.util.spec_from_file_location(
    "check_standards_ledger",
    Path(__file__).with_name("check-standards-ledger.py"),
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load standards ledger checker")
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


def assert_fails(expected: str, function, *args, **kwargs) -> None:
    try:
        function(*args, **kwargs)
    except RuntimeError as error:
        if expected not in str(error):
            raise AssertionError(f"expected {expected!r} in {error!r}") from error
        return
    raise AssertionError("expected validation failure")


def load_inputs() -> tuple[dict, dict, dict, dict, dict]:
    policy = lib.read_policy()
    rfcs = lib.read_source_file(lib.RFC_SOURCES, int)
    local = lib.read_source_file(lib.LOCAL_SOURCES)
    index = json.loads(lib.RFC_INDEX.read_text(encoding="utf-8"))
    errata = json.loads(lib.ERRATA.read_text(encoding="utf-8"))
    return policy, rfcs, local, index, errata


def test_wrong_iana_registry_fails() -> None:
    data = (
        b'<registry xmlns="http://www.iana.org/assignments" id="wrong">'
        b"<title>Wrong</title></registry>"
    )
    assert_fails(
        "snapshot identifies",
        lib.validate_iana_snapshot,
        data,
        "expected",
    )


def test_xml_dtd_and_oversize_fail_before_parse() -> None:
    entity = b"""<!DOCTYPE registry [
    <!ENTITY x "expansion">
    ]><registry xmlns="http://www.iana.org/assignments" id="expected">&x;</registry>
    """
    assert_fails(
        "DTD and entity declarations are forbidden",
        lib.validate_iana_snapshot,
        entity,
        "expected",
    )
    oversized = b"x" * (lib.MAX_RFC_INDEX_BYTES + 1)
    assert_fails(
        "XML exceeds",
        lib.project_rfc_index,
        oversized,
        set(),
    )


def test_fetch_response_cap_fails() -> None:
    class Response:
        status = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        @staticmethod
        def geturl():
            return "https://www.rfc-editor.org/rfc-index.xml"

        @staticmethod
        def read(size):
            return b"x" * size

    original = lib.HTTPS_OPENER.open
    lib.HTTPS_OPENER.open = lambda *_args, **_kwargs: Response()
    try:
        assert_fails(
            "response exceeds 8 bytes",
            lib.fetch,
            "https://www.rfc-editor.org/rfc-index.xml",
            max_bytes=8,
        )
    finally:
        lib.HTTPS_OPENER.open = original


def test_redirect_downgrade_fails() -> None:
    handler = lib.HttpsOnlyRedirectHandler()
    assert_fails(
        "unapproved HTTPS",
        handler.redirect_request,
        None,
        None,
        302,
        "Found",
        {},
        "http://www.rfc-editor.org/rfc-index.xml",
    )


def test_lock_scripts_cannot_generate_pins() -> None:
    sources = lib.read_source_file(lib.LOCAL_SOURCES)
    hashes = lib.read_hash_file(lib.LOCAL_HASHES)
    ledger = json.loads(lib.LEDGER.read_bytes())
    checker.check_local_fetch_inputs(sources, hashes, ledger)
    name = "ITU-T.X.680-202102.pdf"
    for changed in ({"url": sources["ITU-T.X.690-202102.pdf"]["url"]},
                    {"role": "other"}):
        broken = copy.deepcopy(sources)
        broken[name].update(changed)
        assert_fails("differ from the reviewed source ledger", checker.check_local_fetch_inputs,
                     broken, hashes, ledger)
    for pins in ({**hashes, name: "0" * 64}, {k: v for k, v in hashes.items() if k != name}):
        assert_fails("differ from the reviewed source ledger", checker.check_local_fetch_inputs,
                     sources, pins, ledger)
    for name in ("lock-rfcs.sh", "lock-local-references.sh"):
        text = (lib.ROOT / "scripts" / "standards" / name).read_text(
            encoding="utf-8"
        )
        assert "sha256sum" not in text
        assert "never computes or replaces the trust pins" in text


def test_checksum_set_and_bytes_fail_closed() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "one").write_bytes(b"correct")
        digest = lib.sha256(b"correct")
        checker.check_hashes({"one": digest}, root, {"one"}, "fixture")
        assert_fails(
            "checksum set differs",
            checker.check_hashes,
            {"one": digest},
            root,
            {"one", "two"},
            "fixture",
        )
        (root / "one").write_bytes(b"changed")
        assert_fails(
            "checksum mismatch",
            checker.check_hashes,
            {"one": digest},
            root,
            {"one"},
            "fixture",
        )


def test_manifest_only_mode_allows_absent_local_bytes() -> None:
    with tempfile.TemporaryDirectory() as directory:
        checker.check_hashes(
            {"local.pdf": lib.sha256(b"reviewed")},
            Path(directory),
            {"local.pdf"},
            "local fixture",
            verify_files=False,
        )


def test_partial_local_cache_fails_when_verifying() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "one.pdf").write_bytes(b"one")
        manifest = {
            "one.pdf": lib.sha256(b"one"),
            "two.pdf": lib.sha256(b"two"),
        }
        assert_fails(
            "pinned file is missing: two.pdf",
            checker.check_hashes,
            manifest,
            root,
            set(manifest),
            "local fixture",
            verify_files=True,
        )


def test_errata_parser_uses_authoritative_identity() -> None:
    fixture = b"""
    <h2>Verified (1)</h2><table><tr>
    <td>RFC1234 (<a href="/eid42/">42</a>)</td>
    <td>7</td><td>Technical</td><td>source</td><td>person</td>
    <td>TXT</td><td>2026-01-02</td></tr></table>
    """
    records = lib.parse_errata(fixture, 1234)
    assert records == [
        {
            "date_reported": "2026-01-02",
            "id": 42,
            "rfc": 1234,
            "section": "7",
            "status": "Verified",
            "type": "Technical",
            "url": "https://errata.rfc-editor.org/eid42/",
        }
    ]


def test_errata_parser_requires_one_authoritative_outcome() -> None:
    empty = b'<p class="alert alert-info">No matching errata found.</p>'
    assert lib.parse_errata(empty, 1234) == []
    for fixture in (
        b"<html><body>maintenance</body></html>",
        b"<html><body>Please log in</body></html>",
        b"<html><body>Request blocked by WAF</body></html>",
        empty + empty,
    ):
        assert_fails(
            "errata response",
            lib.parse_errata,
            fixture,
            1234,
        )
    assert_fails(
        "errata table row",
        lib.parse_errata,
        b"<h2>Reported (1)</h2><table><tr><td>incomplete</td></tr></table>",
        1234,
    )
    record = b"""
    <h2>Verified (1)</h2><table><tr>
    <td>RFC1234 (42)</td><td>7</td><td>Technical</td><td>source</td>
    <td>person</td><td>TXT</td><td>2026-01-02</td></tr></table>
    """
    assert_fails("contradictory", lib.parse_errata, record + empty, 1234)
    assert_fails("duplicate records", lib.parse_errata, record + record, 1234)
