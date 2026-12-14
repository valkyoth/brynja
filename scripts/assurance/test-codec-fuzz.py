"""Runner policy tests; no network or long campaigns."""
import contextlib
import io
import json
import math
import runpy
import shlex
import subprocess
import tarfile
from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest.mock import patch

import codec_fuzz as local
import codec_fuzz_remote as remote

PROGRESS = runpy.run_path(str(Path(__file__).resolve().parents[1] / "pki/codec_fuzz_progress.py"))


class Runner(unittest.TestCase):
    def test_codec_progress_requires_exact_three_target_group(self):
        calls = []
        fixture = {
            "selected": lambda kind: tuple(f"{kind}_{part}" for part in ("frames", "values", "schema")),
            "source": lambda: "fixture",
            "verify": lambda target, digest: calls.append((target, digest)),
        }
        with patch.object(PROGRESS["runpy"], "run_path", return_value=fixture), \
                contextlib.redirect_stdout(io.StringIO()):
            PROGRESS["require"]("ber", Path("/fixture"))
            PROGRESS["require"]("cer", Path("/fixture"))
            PROGRESS["require"]("ber-bounded", Path("/fixture"))
        self.assertEqual(len(calls), 9)
        self.assertTrue(all(digest == "fixture" for _, digest in calls))

        changed = dict(fixture, selected=lambda _: ("ber_frames",))
        with patch.object(PROGRESS["runpy"], "run_path", return_value=changed), \
                self.assertRaisesRegex(ValueError, "inventory changed"):
            PROGRESS["require"]("ber", Path("/fixture"))

    def test_unpublished_fixed_workspace_and_public_seeds(self):
        manifest = tomllib.loads((local.FUZZ / "Cargo.toml").read_text())
        self.assertIs(manifest["package"]["publish"], False)
        self.assertIn("workspace", manifest)
        self.assertEqual({row["name"] for row in manifest["bin"]}, set(local.TARGETS))
        self.assertEqual(
            set(manifest["dependencies"]),
            {
                "brynja-encoding-der",
                "brynja-encoding-ber",
                "brynja-encoding-cer",
                "brynja-core",
                "libfuzzer-sys",
            },
        )
        self.assertEqual(manifest["dependencies"]["brynja-core"]["path"],
                         "../../crates/brynja-core")
        for codec in ("der", "ber", "cer"):
            dependency = manifest["dependencies"][f"brynja-encoding-{codec}"]
            self.assertEqual(dependency["path"], f"../../crates/brynja-encoding-{codec}")
            self.assertEqual(dependency["features"], ["secret-output"])
        for seed in (local.FUZZ / "seeds").glob("*.hex"):
            self.assertLessEqual(len(bytes.fromhex(seed.read_text())), 4096)

    def test_only_project_targets(self):
        self.assertEqual(local.selected("all"), local.TARGETS)
        self.assertEqual(local.selected("der"), local.TARGETS[:3])
        self.assertEqual(local.selected("ber"), local.TARGETS[3:6])
        self.assertEqual(local.selected("cer"), local.TARGETS[6:9])
        for value in ("https://example.com", "../a", "decode", "sh", "der_frames;id"):
            with self.assertRaises(ValueError):
                local.selected(value)

    def test_smoke_short_stale_and_failed_never_qualify(self):
        good = dict(target="der_frames", source="fixture", commit="a" * 40,
                    mode="release", status="PASS",
                    seconds=3600, elapsed=3601, executions=120)
        local.validated(good, "der_frames", "fixture")
        for key, value in (("mode", "smoke"), ("elapsed", 3599), ("elapsed", math.nan),
                           ("status", "FAIL"), ("source", "old"), ("executions", 0),
                           ("seconds", 10), ("target", "other"), ("commit", "main")):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                local.validated(dict(good, **{key: value}), "der_frames", "fixture")

    def test_scheduler_honors_explicit_concurrency_ceiling(self):
        state = {"active": 0, "maximum": 0, "next": 100, "targets": []}

        class Done:
            def __init__(self, command, **_):
                self.pid = state["next"]
                state["next"] += 1
                state["active"] += 1
                state["maximum"] = max(state["maximum"], state["active"])
                state["targets"].append(command[command.index("--target") + 1])
                self.done = False

            def poll(self):
                if not self.done:
                    self.done = True
                    state["active"] -= 1
                return 0

        targets = local.TARGETS[:5]
        with patch.object(local.subprocess, "Popen", Done), patch.object(
            local.time, "sleep", return_value=None
        ), contextlib.redirect_stdout(io.StringIO()):
            local.schedule(targets, 2, "a" * 40)
        self.assertEqual(state["maximum"], 2)
        self.assertEqual(state["targets"], list(targets))
        for jobs in (0, 17):
            with self.assertRaises(ValueError):
                local.schedule(targets, jobs, "a" * 40)

    def test_explicit_alias_and_project_checkout(self):
        good = {"ssh_alias": "macosbuilder", "checkout": "/work/brynja"}
        result = remote.builder({"mac": good}, "mac")
        self.assertEqual((result.destination, result.checkout), ("macosbuilder", "/work/brynja"))
        for key, value in (("ssh_alias", "-oProxyCommand=sh"), ("ssh_alias", "host;id"),
                           ("checkout", "/"), ("checkout", "/work/../brynja"),
                           ("checkout", "/work/not-brynja"), ("command", "arbitrary")):
            with self.assertRaises(ValueError):
                remote.builder({"mac": dict(good, **{key: value})}, "mac")

    def test_registered_ip_uses_private_key_and_managed_host_file(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            remote, "managed_known_hosts", return_value=Path(tmp) / "known"
        ):
            key = Path(tmp) / "key"
            key.touch()
            row = {
                "host": "192.0.2.1", "user": "ubuntu", "port": 2222,
                "key": str(key), "checkout": "/home/ubuntu/brynja",
                "fingerprint": "SHA256:" + "A" * 43,
                "host_key": "[192.0.2.1]:2222 ssh-ed25519 fixture",
            }
            result = remote.builder({"aws": row}, "aws")
            self.assertEqual(result.destination, "ubuntu@192.0.2.1")
            self.assertIn("2222", result.ssh_options)
            self.assertIn("2222", result.scp_options)
            self.assertIn(str(key), result.ssh_options)

    def test_registration_pins_the_live_ed25519_key(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            remote, "CONFIG", Path(tmp) / "builders.json"
        ), patch.object(
            remote.subprocess, "check_output",
            return_value="192.0.2.1 ssh-ed25519 AAAAfixture\n",
        ), patch.object(remote, "fingerprint", return_value="SHA256:" + "A" * 43):
            key = Path(tmp) / "key"
            key.touch()
            with contextlib.redirect_stdout(io.StringIO()):
                remote.register("aws", "192.0.2.1", "ubuntu", 22, key,
                                "/home/ubuntu/brynja", "SHA256:" + "A" * 43)
            saved = json.loads(remote.CONFIG.read_text())["aws"]
            self.assertEqual(saved["host"], "192.0.2.1")
            self.assertEqual(saved["host_key"], "192.0.2.1 ssh-ed25519 AAAAfixture")
            self.assertEqual(remote.CONFIG.stat().st_mode & 0o777, 0o600)
            with patch.object(remote, "fingerprint", return_value="SHA256:" + "B" * 43):
                with self.assertRaisesRegex(ValueError, "does not match"):
                    with contextlib.redirect_stdout(io.StringIO()):
                        remote.register("bad", "192.0.2.1", "ubuntu", 22, key,
                                        "/home/ubuntu/brynja", "SHA256:" + "A" * 43)

    def test_remote_is_fixed_and_commit_bound(self):
        result = remote.remote_command("/work/brynja", "start", "der_values", "a" * 40)
        self.assertIn("scripts/assurance/codec_fuzz.py", result)
        self.assertIn("github.com:valkyoth/brynja.git", result)
        self.assertIn("a" * 40, result)
        self.assertNotIn("assert ", result)
        for action in remote.REMOTE_ACTIONS:
            self.assertIn("scripts/assurance/codec_fuzz.py",
                          remote.remote_command("/work/brynja", action, "der_frames", "a" * 40))
        for action, target, commit in (("exec", "all", "a" * 40),
                                      ("start", "anything", "a" * 40),
                                      ("start", "all", "main")):
            with self.assertRaises(ValueError):
                remote.remote_command("/work/brynja", action, target, commit)
        parallel = remote.remote_command("/work/brynja", "start", "cer", "a" * 40, 3)
        self.assertIn("'--jobs','3'", shlex.split(parallel)[2])
        for action, jobs in (("status", 2), ("start", 0), ("start", 17)):
            with self.assertRaises(ValueError):
                remote.remote_command("/work/brynja", action, "cer", "a" * 40, jobs)
        bootstrap = remote.prepare_command("/home/ubuntu/brynja", "a" * 40)
        compile(shlex.split(bootstrap)[2], "<bootstrap>", "exec")
        compile(shlex.split(result)[2], "<remote>", "exec")
        self.assertIn("https://github.com/valkyoth/brynja.git", bootstrap)
        self.assertIn("nightly-2026-12-01", bootstrap)
        self.assertIn("cargo-fuzz", bootstrap)
        self.assertNotIn("apt-get", bootstrap)
        self.assertNotIn("'sudo'", bootstrap)

    def test_remote_provisioning_requires_explicit_approvals(self):
        denied = remote.provision_command(False, False)
        approved = remote.provision_command(True, True)
        denied_script = shlex.split(denied)[2]
        approved_script = shlex.split(approved)[2]
        subprocess.run(["sh", "-n", "-c", denied_script], check=True)
        subprocess.run(["sh", "-n", "-c", approved_script], check=True)
        self.assertIn("bootstrap_rustup=no", denied_script)
        self.assertIn("install_prerequisites=no", denied_script)
        self.assertIn("bootstrap_rustup=yes", approved_script)
        self.assertIn("install_prerequisites=yes", approved_script)
        self.assertIn("apt-get install -y", approved_script)
        self.assertIn("https://sh.rustup.rs", approved_script)
        self.assertNotIn("curl |", approved_script)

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
        # The synthetic record must not depend on the checkout's Git remote or HEAD.
        commit = "a" * 40
        with (tempfile.TemporaryDirectory() as tmp,
              patch.object(local, "STATE", Path(tmp)),
              patch.object(local, "identity", return_value=commit) as identity):
            base = Path(tmp) / "fixture" / "der_frames"
            folder = base / ("a" * 32)
            (folder / "corpus").mkdir(parents=True)
            (folder / "artifacts").mkdir()
            (folder / "binary").write_bytes(b"fixture binary")
            (folder / "run.log").write_bytes(b"fixture log")
            (folder / "corpus/one").write_bytes(b"public seed")
            record = dict(target="der_frames", source="fixture", commit=commit,
                          mode="release", status="PASS",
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
            identity.return_value = "b" * 40
            with self.assertRaisesRegex(ValueError, "stale"):
                local.verify("der_frames", "fixture", unpacked)
            identity.return_value = commit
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
