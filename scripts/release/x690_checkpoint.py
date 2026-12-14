"""One-off v0.35.3 checkpoint: verify the original signed-tag X.690 inputs and results."""

import argparse
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
TAG = "v0.35.2"
OBJECT = "db2f09e33e137f1c39dab3ff25e418dcaf2ad1d3"
COMMIT = "44574d6ea04bdc25ee861574ff234da0cea8960c"
SOURCE = "b9062c9dc8d5cae18fef56032c7fdbd9e6513ec53ef545898f932878ca38720c"
CODECS = ("der", "ber", "cer")
CRATES = ("brynja-core", *("brynja-encoding-" + c for c in ("asn1", *CODECS)))
SUITE = Path("assurance/der-fuzz")
RUNNER = Path("scripts/assurance/codec_fuzz.py")
FILES = (RUNNER, RUNNER.with_name("codec_fuzz_remote.py"), Path("rust-toolchain.toml"))
TREES = (Path(".cargo"), SUITE, *(Path("crates") / c for c in CRATES))


def git(folder, *args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=folder, text=True).strip()


def signed_snapshot(root, dest):
    """Check out just the verification inputs, leaving the caller's Git index untouched."""
    ref = "refs/tags/" + TAG
    if git(root, "rev-parse", ref, ref + "^{commit}").splitlines() != [OBJECT, COMMIT]:
        raise ValueError("unexpected X.690 baseline tag or commit")
    git(root, "verify-tag", OBJECT)
    git(root, "merge-base", "--is-ancestor", COMMIT, "HEAD")
    git(root, "clone", "--quiet", "--shared", "--no-checkout", "--origin", "parent",
        "--revision", COMMIT, str(root), str(dest))
    if git(dest, "rev-parse", "HEAD") != COMMIT:
        raise ValueError("incorrect local snapshot")
    git(dest, "remote", "add", "origin", git(root, "remote", "get-url", "origin"))
    git(dest, "restore", "--source", COMMIT, "--worktree", "--", "Cargo.toml", "Cargo.lock",
        *map(str, FILES + TREES))


def files(root):
    """Include new/ignored source files and implicit build scripts, not just tracked files."""
    result = {}

    def add(path):
        relative = path.relative_to(root)
        if path.is_symlink() or not path.is_file() or path.resolve() != root / relative:
            raise ValueError(f"not a regular input: {relative}")
        result[relative] = hashlib.sha256(path.read_bytes()).digest()

    for relative in FILES:
        add(root / relative)
    for relative in TREES:
        folder = root / relative
        if folder.is_symlink() or not folder.is_dir():
            raise ValueError(f"missing or redirected inputs: {relative}")
        for path in folder.iterdir():
            if relative == SUITE and path.name == "target":
                continue
            if relative.parent == Path("crates") and path.name == "README.md":
                continue  # None of these five crates includes its README as source.
            if path.is_symlink() or not path.is_dir():
                add(path)
            else:
                for child in path.rglob("*"):
                    if child.is_symlink() or not child.is_dir():
                        add(child)
    return result


def compare_inputs(root, base, plan):
    release = plan["release"]
    if (release["version"], release["milestone"], release["stage"]) != ("0.35.3", "0.35.3", "public"):
        raise ValueError("signed X.690 reuse is only authorized for public v0.35.3")
    old, new = files(base), files(root)
    if new != old:
        changed = sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k))
        raise ValueError(f"codec input changed: {changed[0]}")
    for path in ("rust-toolchain", ".cargo/config", ".cargo/config.toml", "assurance/.cargo",
                 "crates/.cargo", "scripts/assurance/.cargo"):
        if (root / path).exists() or (root / path).is_symlink():
            raise ValueError(f"unexpected build override: {path}")

    # Reconstruct the two expected files byte for byte. Only local version
    # numbers of unrelated release packages may move, not features, profiles,
    # dependency edges, paths, registry versions, checksums or build settings.
    manifest = (base / "Cargo.toml").read_bytes()
    lock = (base / "Cargo.lock").read_bytes()
    deps = tomllib.loads(manifest.decode())["workspace"]["dependencies"]
    for entry in tomllib.loads(lock.decode())["package"]:
        name, before = entry["name"], entry["version"]
        if "source" in entry or name in CRATES or name not in plan["crates"]:
            continue
        row = plan["crates"][name]
        if not row["publish"] or before == row["version"]:
            continue
        after = row["version"]
        header = f'[[package]]\nname = "{name}"\nversion = '
        lock = lock.replace(f'{header}"{before}"'.encode(), f'{header}"{after}"'.encode(), 1)
        if name in deps and deps[name].get("path") == f"crates/{name}":
            prefix = f'{name} = {{ path = "crates/{name}", version = "='
            manifest = manifest.replace(f'{prefix}{before}"'.encode(), f'{prefix}{after}"'.encode(), 1)
    for path, expected in (("Cargo.toml", manifest), ("Cargo.lock", lock)):
        if (root / path).is_symlink() or (root / path).read_bytes() != expected:
            raise ValueError(f"unexpected workspace change in {path}")


def verify(kind, root=ROOT):
    plan = tomllib.loads((root / "release-crates.toml").read_text())
    codec = "ber" if kind == "ber-bounded" else kind
    if codec not in CODECS:
        raise ValueError("unknown codec evidence")
    if codec == "der":
        runpy.run_path(str(root / "scripts/pki/der_progress.py"))["load"](root, strict=True)
    with tempfile.TemporaryDirectory(prefix="brynja-x690-tag-") as tmp:
        base = Path(tmp).resolve() / "signed"
        signed_snapshot(root, base)
        compare_inputs(root, base, plan)
        # Run the signed release's unmodified verifier in its own real checkout.
        # The records stay in place and must still name that release, not HEAD.
        original = runpy.run_path(str(base / RUNNER))
        original["identity"](COMMIT)
        if original["source"]() != SOURCE:
            raise ValueError("different source digest in signed codec release")
        targets = tuple(f"{codec}_{area}" for area in ("frames", "values", "schema"))
        if original["selected"](codec) != targets:
            raise ValueError("unexpected evidence inventory")
        for target in targets:
            result = original["verify"](target, SOURCE, state=root / "target/codec-fuzz")
            print(f"{kind}: {target} verified reuse from {TAG} ({result['executions']} executions)")
    print(f"v0.35.3: verified {TAG} evidence, not a fresh run; original source {SOURCE}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=(*CODECS, "ber-bounded"))
    try:
        verify(parser.parse_args().kind)
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
