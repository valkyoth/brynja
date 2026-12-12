"""Runner policy tests; no network or long campaigns."""
import io
import math
import tarfile
from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest.mock import patch

import codec_fuzz as local
import codec_fuzz_remote as remote


class Runner(unittest.TestCase):
    def test_unpublished_fixed_workspace_and_public_seeds(self):
        manifest = tomllib.loads((local.FUZZ / "Cargo.toml").read_text())
        self.assertIs(manifest["package"]["publish"], False)
        self.assertIn("workspace", manifest)
        self.assertEqual({row["name"] for row in manifest["bin"]}, set(local.TARGETS))
        self.assertEqual(set(manifest["dependencies"]), {"brynja-encoding-der", "libfuzzer-sys"})
        self.assertEqual(manifest["dependencies"]["brynja-encoding-der"]["path"],
                         "../../crates/brynja-encoding-der")
        for seed in (local.FUZZ / "seeds").glob("*.hex"):
            self.assertLessEqual(len(bytes.fromhex(seed.read_text())), 4096)

    def test_only_project_targets(self):
        self.assertEqual(local.selected("all"), local.TARGETS)
        for value in ("https://example.com", "../a", "decode", "sh", "der_frames;id"):
            with self.assertRaises(ValueError):
                local.selected(value)

    def test_smoke_short_stale_and_failed_never_qualify(self):
        good = dict(target="der_frames", source="fixture", mode="release", status="PASS",
                    seconds=3600, elapsed=3601, executions=120)
        local.validated(good, "der_frames", "fixture")
        for key, value in (("mode", "smoke"), ("elapsed", 3599), ("elapsed", math.nan),
                           ("status", "FAIL"), ("source", "old"), ("executions", 0),
                           ("seconds", 10), ("target", "other")):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                local.validated(dict(good, **{key: value}), "der_frames", "fixture")

    def test_explicit_alias_and_project_checkout(self):
        good = {"ssh_alias": "macosbuilder", "checkout": "/work/brynja"}
        self.assertEqual(remote.builder({"mac": good}, "mac"), ("macosbuilder", "/work/brynja"))
        for key, value in (("ssh_alias", "-oProxyCommand=sh"), ("ssh_alias", "host;id"),
                           ("checkout", "/"), ("checkout", "/work/../brynja"),
                           ("checkout", "/work/not-brynja"), ("command", "arbitrary")):
            with self.assertRaises(ValueError):
                remote.builder({"mac": dict(good, **{key: value})}, "mac")

    def test_remote_is_fixed_and_commit_bound(self):
        result = remote.remote_command("/work/brynja", "start", "der_values", "a" * 40)
        self.assertIn("scripts/assurance/codec_fuzz.py", result)
        self.assertIn("github.com:valkyoth/brynja.git", result)
        self.assertIn("a" * 40, result)
        self.assertNotIn("assert ", result)
        for action, target, commit in (("exec", "all", "a" * 40),
                                      ("start", "anything", "a" * 40),
                                      ("start", "all", "main")):
            with self.assertRaises(ValueError):
                remote.remote_command("/work/brynja", action, target, commit)

    def test_environment_omits_compiler_and_loader_overrides(self):
        with patch.dict(local.os.environ, {"RUSTFLAGS": "override", "LD_PRELOAD": "file",
                                           "CARGO_BUILD_RUSTC_WRAPPER": "other"}):
            env = local.environment()
            self.assertNotIn("RUSTFLAGS", env)
            self.assertNotIn("LD_PRELOAD", env)
            self.assertNotIn("CARGO_BUILD_RUSTC_WRAPPER", env)
            self.assertEqual(env["CARGO_NET_OFFLINE"], "true")

    def test_build_configuration_is_not_silently_inherited(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".cargo").mkdir()
            (root / ".cargo/config.toml").write_text("[build]")
            with patch.object(local, "ROOT", root), self.assertRaises(ValueError):
                local.no_build_overrides()

    def test_collection_rejects_unexpected_members(self):
        for name, kind in (("../outside", tarfile.REGTYPE),
                           ("fixture/der_frames/pass.json", tarfile.SYMTYPE),
                           ("fixture/other/pass.json", tarfile.REGTYPE)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                archive = root / "bad.tar.gz"
                with tarfile.open(archive, "w:gz") as output:
                    item = tarfile.TarInfo(name)
                    item.type = kind
                    item.linkname = "/outside" if kind == tarfile.SYMTYPE else ""
                    item.size = 0
                    output.addfile(item, io.BytesIO())
                with self.assertRaises(ValueError):
                    remote.unpack(archive, root / "unpacked", "fixture", ("der_frames",))

    def test_retained_record_requires_all_artifacts_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(local, "STATE", Path(tmp)):
            base = Path(tmp) / "fixture" / "der_frames"
            folder = base / ("a" * 32)
            (folder / "corpus").mkdir(parents=True)
            (folder / "artifacts").mkdir()
            (folder / "binary").write_bytes(b"fixture binary")
            (folder / "run.log").write_bytes(b"fixture log")
            (folder / "corpus/one").write_bytes(b"public seed")
            record = dict(target="der_frames", source="fixture", mode="release", status="PASS",
                          seconds=3600, elapsed=3601, executions=120,
                          binary_sha256=local.sha(folder / "binary"),
                          log_sha256=local.sha(folder / "run.log"),
                          corpus_sha256=local.corpus_hash(folder / "corpus"))
            local.write_json(folder / "result.json", record)
            local.write_json(base / "pass.json", {"attempt": "a" * 32})
            local.verify("der_frames", "fixture")
            exported = local.bundle("der_frames", "fixture")
            unpacked = Path(tmp) / "collected"
            unpacked.mkdir()
            remote.unpack(exported, unpacked, "fixture", ("der_frames",))
            local.verify("der_frames", "fixture", unpacked)
            for path in ("binary", "run.log", "corpus/one"):
                file = folder / path
                original = file.read_bytes()
                file.write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    local.verify("der_frames", "fixture")
                file.write_bytes(original)
            (folder / "artifacts/crash").touch()
            with self.assertRaises(ValueError):
                local.verify("der_frames", "fixture")


if __name__ == "__main__":
    unittest.main()
