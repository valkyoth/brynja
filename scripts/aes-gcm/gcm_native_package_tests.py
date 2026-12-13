"""Installed and native bundle tests for the GCM archive runner."""

import importlib.util
import json
import os
from pathlib import Path
from subprocess import CompletedProcess
import tempfile
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("native_pairs", Path(__file__).with_name("run-native-pairs.py"))
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)

spec = importlib.util.spec_from_file_location("installed", Path(__file__).with_name("check-installed-consumer.py"))
installed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installed)


class InstalledEvidenceTests(unittest.TestCase):
    def test_failed_linked_screen_never_runs_or_reports_success(self):
        binary = Path("prefix/bin/consumer")
        linked = {"digest": Mock(return_value="before"), "load": Mock(return_value="image"),
                  "review": Mock(side_effect=ValueError("missing paired hash start"))}
        with patch.object(installed.pkg, "run") as run, patch("builtins.print") as emit:
            with self.assertRaisesRegex(ValueError, "missing paired"):
                installed.run_installed(binary, Path("."), {}, "1.90.0", "direct", "gmac-execution", 10, linked)
            linked["load"].assert_called_once_with(binary)
            linked["review"].assert_called_once_with("image", "1.90.0")
            run.assert_not_called()
            emit.assert_not_called()

    def test_changed_installed_binary_fails_even_after_matching_answers(self):
        binary = Path("prefix/bin/consumer")
        linked = {"digest": Mock(side_effect=["before", "after"]), "load": Mock(), "review": Mock(return_value=30)}
        with patch.object(installed.pkg, "run", return_value=CompletedProcess([], 0, "INSTALLED_CONSUMER_PASS [10, 10, 10]\n")) as run, patch("builtins.print") as emit:
            with self.assertRaisesRegex(ValueError, "changed during replay"):
                installed.run_installed(binary, Path("."), {}, "1.90.0", "direct", "gmac-execution", 10, linked)
            run.assert_called_once_with([str(binary)], Path("."), {})
            self.assertEqual([args.args for args in linked["digest"].call_args_list], [(binary,), (binary,)])
            emit.assert_not_called()


class NativeLeafGuardTests(unittest.TestCase):
    case = "ghash::interrupted_pair_update_clears_live_frame"
    marker = "GHASH_PAIRED_LIVE_CLEANUP_COMPLETE"
    summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.01s"

    def test_requires_one_executed_named_test_and_one_completion_marker(self):
        passed = f"test {self.case} ... ok"
        for lines in ([passed, self.summary], [self.marker, self.summary],
                      [passed, self.marker], [passed, self.marker + "_SKIPPED", self.summary],
                      [passed, self.marker, self.marker, self.summary],
                      [passed, passed, self.marker, self.summary],
                      [passed, self.marker, self.summary, self.summary],
                      [passed, self.marker, self.summary.replace("0 ignored", "1 ignored")],
                      [passed, self.marker, self.summary.replace("1 passed", "0 passed")]):
            with self.subTest(lines=lines), self.assertRaisesRegex(ValueError, "leaf guard"):
                native.leaf_guard(Mock(return_value="\n".join(lines)), ["cargo"], [])
        native.leaf_guard(Mock(return_value="\r\n".join([self.marker, passed, self.summary])), ["cargo"], [])

    def test_each_host_and_compiler_requires_generic_leaf_run_before_recording(self):
        # Only exercise orchestration here; simulated output is not ISA evidence.
        for host, (system, machine, target, _) in native.TARGETS.items():
            for skip in (False, True):
                with self.subTest(host=host, skip=skip), tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / "results"
                    versions = []

                    def copy(_src, dst, _pin):
                        dst.mkdir()
                        (dst / "cases.json").write_text("{}")

                    def launch(argv, *, env, **_kwargs):
                        if argv[-1] == "-vV":
                            text = "host: " + target
                        elif len(argv) == 1:
                            text = "AES_STATIC_HOST_BUNDLE_PASS"
                        elif "test" not in argv:
                            text = ""
                        elif "brynja-universal-hash-ghash" in argv:
                            self.assertEqual(argv[2:], ["test", "--locked", "--offline", "--release",
                                "--target", target, "--no-default-features", "-p", "brynja-universal-hash-ghash",
                                "--features", "__mode-execution", "--lib", "--", "--exact", self.case, "--nocapture"])
                            self.assertNotIn("RUSTFLAGS", env)
                            versions.append(argv[1])
                            text = f"test {self.case} ... ok\n{self.summary}\n" + ("" if skip else self.marker)
                        else:
                            owner = "brynja-aead-gcm" if "--lib" in argv else "brynja-crypto"
                            self.assertEqual(argv[argv.index("-p") + 1], owner)
                            count = {"aead_pair": 1 if env["RUSTFLAGS"].endswith("-aes") else 3,
                                     "ghash_runtime": 1, "aes_gcm::portable::paired::tests::": 3,
                                     "aes_gcm::interruptions::tests::": 9}[argv[-1]]
                            text = f"test result: ok. {count} passed; 0 failed; 0 ignored;"
                        return CompletedProcess(argv, 0, stdout=text)

                    with patch.object(native, "verified_copy", copy), patch.object(native, "no_cargo_config"), \
                         patch.object(native.platform, "system", return_value=system), \
                         patch.object(native.platform, "machine", return_value=machine), \
                         patch.object(native.subprocess, "run", side_effect=launch), patch("builtins.print"):
                        if skip:
                            with self.assertRaisesRegex(ValueError, "leaf guard"):
                                native.run(host, out, "pin")
                            self.assertEqual(list(out.iterdir()), [])
                            self.assertEqual(versions, ["+1.90.0"])
                        else:
                            native.run(host, out, "pin")
                            self.assertEqual(versions, ["+1.90.0", "+1.100.0"])
                            for v in versions:
                                tests = json.loads((out / (v[1:] + ".json")).read_text())["tests"]
                                self.assertEqual((tests["leaf-guard"], sum(tests.values())), (1, 18))


class NativeBundleTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.source = self.base / "incoming"
        self.source.mkdir()
        self.file = self.source / "case.txt"
        self.file.write_bytes(b"public test data")
        self.entries = {"case.txt": native.sha(self.file)}
        self.dest = self.base / "private"
        self.sign()

    def sign(self, raw=None):
        manifest = self.source / "inputs.json"
        manifest.write_text(json.dumps(self.entries) if raw is None else raw)
        self.pin = native.sha(manifest)

    def rejected(self, reason=None):
        # No tool invocation and not even an empty evidence directory on rejection.
        with patch.object(native, "ROOT", self.source), patch.object(native.subprocess, "run") as execute, \
                patch.object(native.platform, "system", return_value="Linux"), \
                patch.object(native.platform, "machine", return_value="aarch64"):
            failure = (self.assertRaisesRegex(ValueError, reason) if reason
                       else self.assertRaises((ValueError, FileNotFoundError)))
            with failure:
                native.run("linux-arm64", self.base / "results", self.pin)
            execute.assert_not_called()
            self.assertFalse((self.base / "results").exists())

    def test_copy_isolated_from_later_source_changes(self):
        native.verified_copy(self.source, self.dest, self.pin)
        self.file.write_bytes(b"changed after admission")
        self.assertEqual((self.dest / "case.txt").read_bytes(), b"public test data")

    def test_wrong_pin_modified_and_missing_files(self):
        self.pin = "0"*64
        self.rejected()
        self.sign()
        self.file.write_bytes(b"changed before admission")
        self.rejected()
        self.file.unlink()
        self.rejected()

    def test_unlisted_files_and_empty_directories(self):
        extra = self.source / "extra"
        extra.touch()
        self.rejected()
        extra.unlink()
        extra.mkdir()
        self.rejected()

    def test_rejects_links_without_following_them(self):
        self.file.rename(self.base / "other")
        self.file.symlink_to(self.base / "other")
        self.rejected()  # target hashes correctly
        self.file.unlink()
        self.file.symlink_to(self.base / "absent")
        self.rejected()
        self.file.unlink()
        other = self.base / "directory"
        other.mkdir()
        (other / "case.txt").write_bytes(b"public test data")
        self.file.symlink_to(other, target_is_directory=True)
        self.entries = {"case.txt/case.txt": native.sha(other / "case.txt")}
        self.sign()
        self.rejected()

    def test_nonregular_file(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no filesystem FIFO on this platform")
        self.file.unlink()
        os.mkfifo(self.file)
        self.rejected()

    def test_unsafe_and_ambiguous_manifest_names(self):
        for name in ("../outside", "/absolute", "C:/absolute", "C:relative", "dir\\file",
                     "foo//bar", "foo/./bar", "trailing.", "NUL.txt", "alternate:stream",
                     "INPUTS.JSON", "CASE.txt", "case.txt/nested", ".cargo/config",
                     "child/.CaRgO/config.toml"):
            with self.subTest(name=name):
                self.entries = {"case.txt": native.sha(self.file), name: "0"*64}
                self.sign()
                self.rejected("unsafe manifest|ambiguous manifest|file used as directory")
        self.sign('{"case.txt":"first","case.txt":"second"}')
        self.rejected("duplicate manifest")

    def test_manifest_itself_may_not_be_a_link(self):
        path = self.source / "inputs.json"
        path.rename(self.base / "external-manifest")
        path.symlink_to(self.base / "external-manifest")
        self.rejected("link or unexpected")

    def test_configuration_rechecked_before_each_command(self):
        (self.source / "cases.json").write_bytes(b"{}")
        self.entries["cases.json"] = native.sha(self.source / "cases.json")
        self.sign()
        for inject_home in (False, True):
            def first_command(args, *, cwd, env, **kwargs):
                self.assertNotEqual(cwd, self.source)
                config_root = Path(env["CARGO_HOME"]) if inject_home else cwd / ".cargo"
                config_root.mkdir()
                (config_root / "config.toml").touch()
                return CompletedProcess(args, 0, stdout="host: aarch64-unknown-linux-gnu\n")
            with patch.object(native, "ROOT", self.source), \
                    patch.object(native.platform, "system", return_value="Linux"), \
                    patch.object(native.platform, "machine", return_value="aarch64"), \
                    patch.object(native.subprocess, "run", side_effect=first_command) as execute:
                with self.assertRaisesRegex(ValueError, "ambient"):
                    native.run("linux-arm64", self.base / f"out-{inject_home}", self.pin)
                self.assertEqual(execute.call_count, 1)

    def test_both_ambient_config_names_and_both_trees(self):
        for parent in (self.source, self.base):
            cargo = parent / ".cargo"
            cargo.mkdir()
            for name in ("config", "config.toml"):
                config = cargo / name
                config.touch()
                self.rejected()
                config.unlink()
            cargo.rmdir()
        self.dest.mkdir()
        (self.dest / ".cargo").mkdir()
        (self.dest / ".cargo/config").touch()
        with self.assertRaisesRegex(ValueError, "ambient"):
            native.verified_copy(self.source, self.dest / "bundle", self.pin)
