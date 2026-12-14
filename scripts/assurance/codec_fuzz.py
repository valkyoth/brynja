"""Brynja-only X.690 campaigns. No arbitrary target, command, URL or installer."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import math
import re
import signal
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
FUZZ = ROOT / "assurance/der-fuzz"
STATE = ROOT / "target/codec-fuzz"
TARGETS = tuple(
    f"{codec}_{area}"
    for codec in ("der", "ber", "cer")
    for area in ("frames", "values", "schema")
)
GROUPS = {
    "der": TARGETS[0:3],
    "ber": TARGETS[3:6],
    "cer": TARGETS[6:9],
    "all": TARGETS,
}
NIGHTLY = "nightly-2026-12-01"
CARGO_FUZZ = "cargo-fuzz 0.13.2"
SECONDS = 3600
ORIGINS = ("https://github.com/valkyoth/brynja.git", "git@github.com:valkyoth/brynja.git")


def command(args, **kw):
    return subprocess.check_output(args, cwd=ROOT, text=True, **kw).strip()


def sha(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"not a regular evidence file: {path.name}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source():
    files = [ROOT / "Cargo.toml", ROOT / "Cargo.lock", Path(__file__).resolve(),
             Path(__file__).with_name("codec_fuzz_remote.py")]
    for folder in (
        "crates/brynja-core",
        "crates/brynja-encoding-asn1",
        "crates/brynja-encoding-der",
        "crates/brynja-encoding-ber",
        "crates/brynja-encoding-cer",
        "assurance/der-fuzz",
    ):
        base = ROOT / folder
        files.append(base / "Cargo.toml")
        files.extend(p for p in (base / "src").rglob("*") if p.is_file())
    files.extend(FUZZ.glob("fuzz_targets/*.rs"))
    files.extend(FUZZ.glob("seeds/*.hex"))
    files.append(FUZZ / "Cargo.lock")
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(bytes.fromhex(sha(path)))
    return digest.hexdigest()


def identity(expected=None):
    if command(["git", "remote", "get-url", "origin"]) not in ORIGINS:
        raise ValueError("only the Brynja repository is supported")
    commit = command(["git", "rev-parse", "HEAD"])
    if expected and expected != commit:
        raise ValueError("builder is on a different commit")
    return commit


def environment():
    # Do not inherit Cargo wrappers, alternate compiler flags, sanitizer disabling,
    # arbitrary loaders, or cargo-fuzz overrides.
    env = {k: os.environ[k] for k in ("PATH", "HOME", "RUSTUP_HOME", "TMPDIR")
           if k in os.environ}
    env.update(CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0", LC_ALL="C")
    return env


def no_build_overrides():
    # Cargo reads config from the working directory's ancestors and Cargo home.
    # No automatic fallback to an overridden toolchain or linker.
    folders = [ROOT, *ROOT.parents, Path.home()]
    for folder in folders:
        for name in ("config", "config.toml"):
            path = folder / ".cargo" / name
            if path.exists() or path.is_symlink():
                raise ValueError(f"review ambient Cargo configuration before fuzzing: {path}")


def write_json(path, value):
    tmp = path.with_suffix(".tmp")
    with tmp.open("x") as output:
        json.dump(value, output, sort_keys=True, indent=2)
        output.write("\n")
    tmp.replace(path)


def corpus_hash(folder):
    digest = hashlib.sha256()
    for p in sorted(folder.iterdir()):
        digest.update(p.name.encode() + b"\0" + bytes.fromhex(sha(p)))
    return digest.hexdigest()


def validated(record, target, digest, *, floor=SECONDS, commit=None):
    if (record.get("target") != target or target not in TARGETS
            or record.get("source") != digest or record.get("mode") != "release"
            or record.get("status") != "PASS"
            or not isinstance(record.get("commit"), str)
            or not re.fullmatch(r"[a-f0-9]{40}", record["commit"])
            or (commit is not None and record["commit"] != commit)
            or record.get("seconds") != SECONDS
            or not isinstance(record.get("elapsed"), (float, int))
            or not math.isfinite(record["elapsed"])
            or record["elapsed"] < floor
            or record.get("executions", 0) <= 0):
        raise ValueError("missing, incomplete, smoke or stale campaign")


def verify(target, digest, state=None):
    base = (STATE if state is None else state) / digest / target
    pointer = json.loads((base / "pass.json").read_text())
    attempt = pointer["attempt"]
    if not re.fullmatch(r"[a-f0-9]{32}", attempt):
        raise ValueError("invalid attempt")
    folder = base / attempt
    record = json.loads((folder / "result.json").read_text())
    validated(record, target, digest, commit=identity())
    if (sha(folder / "run.log") != record["log_sha256"]
            or sha(folder / "binary") != record["binary_sha256"]
            or corpus_hash(folder / "corpus") != record["corpus_sha256"]
            or any((folder / "artifacts").iterdir())):
        raise ValueError("campaign files changed or artifacts remain")
    return record


def bundle(target, digest):
    import tarfile
    STATE.mkdir(parents=True, exist_ok=True)
    path = STATE / f"export-{digest}-{target}.tar.gz"
    temporary = path.with_suffix("." + uuid.uuid4().hex)
    with tarfile.open(temporary, "w:gz") as archive:
        for name in selected(target):
            verify(name, digest)
            base = STATE / digest / name
            attempt = json.loads((base / "pass.json").read_text())["attempt"]
            archive.add(base / "pass.json", arcname=f"{digest}/{name}/pass.json")
            for file in sorted((base / attempt).rglob("*")):
                if file.is_symlink():
                    raise ValueError("linked evidence cannot be exported")
                if file.is_file():
                    archive.add(file, arcname=str(file.relative_to(STATE)))
    temporary.replace(path)
    return path


def selected(target):
    if target in GROUPS:
        return GROUPS[target]
    if target not in TARGETS:
        raise ValueError("not a Brynja codec target")
    return (target,)


def schedule(targets, jobs, commit, worker_action="worker"):
    """Run fixed single-target workers with an explicit concurrency ceiling."""
    if not 1 <= jobs <= 16:
        raise ValueError("jobs must be between 1 and 16")
    if worker_action not in ("worker", "smoke"):
        raise ValueError("invalid fixed worker action")
    queue = list(targets)
    active = {}
    failed = []
    try:
        while queue or active:
            while queue and len(active) < jobs and not failed:
                target = queue.pop(0)
                process = subprocess.Popen(
                    [
                        sys.executable,
                        str(Path(__file__).resolve()),
                        worker_action,
                        "--target",
                        target,
                        "--expect-commit",
                        commit,
                    ],
                    cwd=ROOT,
                )
                active[process.pid] = (target, process)
                print(f"scheduled {target}: worker PID {process.pid}", flush=True)
            if not active:
                break
            time.sleep(1)
            for pid, (target, process) in list(active.items()):
                code = process.poll()
                if code is None:
                    continue
                del active[pid]
                if code:
                    failed.append((target, code))
                else:
                    print(f"completed {target}", flush=True)
        if failed:
            names = ", ".join(f"{name} (exit {code})" for name, code in failed)
            raise ValueError(f"campaign workers failed: {names}")
    finally:
        for _, process in active.values():
            process.terminate()
        for _, process in active.values():
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def progress(target, digest):
    base = STATE / digest / target
    for path in sorted(base.glob("*/running.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        if not (path.parent / "result.json").exists():
            record = json.loads(path.read_text())
            try:
                os.kill(record["pid"], 0)
            except (OSError, KeyError):
                continue
            # PID existence is a progress hint, never acceptance evidence.
            return f"worker PID {record['pid']} exists; {record['mode']} attempt {path.parent.name}"
    return "pending, interrupted or evidence needs inspection"


def run(target, mode, digest, commit):
    import fcntl
    import shutil
    no_build_overrides()
    if mode == "release" and command(["git", "status", "--porcelain", "--untracked-files=all"]):
        raise ValueError("release worker requires a clean checkout")
    base = STATE / digest / target
    base.mkdir(parents=True, exist_ok=True)
    with (base / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if mode == "release":
            try:
                verify(target, digest)
                print(f"{target}: retained matching release PASS", flush=True)
                return
            except (OSError, ValueError, KeyError):
                pass
        attempt = uuid.uuid4().hex
        folder = base / attempt
        folder.mkdir()
        corpus, artifacts = folder / "corpus", folder / "artifacts"
        corpus.mkdir()
        artifacts.mkdir()
        # Reuse only trusted committed public seeds; never import remote documents.
        for seed in FUZZ.glob("seeds/*.hex"):
            (corpus / seed.stem).write_bytes(bytes.fromhex(seed.read_text()))
        # Resume the corpus of an interrupted attempt; never hide a recorded failure.
        prior = sorted(p for p in base.iterdir()
                       if p.is_dir() and re.fullmatch(r"[a-f0-9]{32}", p.name) and p != folder)
        for previous in prior:
            result = previous / "result.json"
            if result.is_file() and json.loads(result.read_text()).get("status") == "FAIL":
                raise ValueError(f"{target}: a failed attempt needs review before restarting")
            if (previous / "artifacts").is_dir() and any((previous / "artifacts").iterdir()):
                raise ValueError(f"{target}: retained artifacts need review")
            for entry in (previous / "corpus").glob("*"):
                key = sha(entry)
                if entry.stat().st_size <= 4096:
                    shutil.copyfile(entry, corpus / key)
        env = environment()
        rustc = command(["rustc", "+" + NIGHTLY, "-Vv"], env=env)
        host = next(line[6:] for line in rustc.splitlines() if line.startswith("host: "))
        if host not in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
                        "aarch64-apple-darwin"):
            raise ValueError("native fuzz host not qualified; use corpus/unit replay there")
        if command(["cargo", "fuzz", "--version"], env=env) != CARGO_FUZZ:
            raise ValueError("cargo-fuzz version differs from the reviewed runner")
        build = STATE / "build"
        with (folder / "build.log").open("x") as log:
            subprocess.run(["cargo", "+" + NIGHTLY, "fuzz", "build", target,
                            "--fuzz-dir", str(FUZZ), "--target-dir", str(build)],
                           cwd=ROOT, env=env, stdout=log, stderr=log, check=True, timeout=600)
        shutil.copy2(build / host / "release" / target, folder / "binary")
        binary_hash = sha(folder / "binary")
        args = [str(folder / "binary"), str(corpus), "-max_len=4096", "-timeout=10",
                "-rss_limit_mb=1024", "-print_final_stats=1", "-max_total_time=" +
                str(SECONDS if mode == "release" else 10),
                "-artifact_prefix=" + str(artifacts) + "/"]
        start = time.monotonic()
        write_json(folder / "running.json", {"target": target, "pid": os.getpid(),
                   "commit": commit, "source": digest, "mode": mode})
        with (folder / "run.log").open("x") as log:
            child = subprocess.Popen(args, cwd=ROOT, env=env, stdout=log, stderr=log,
                                     start_new_session=True)
            try:
                code = child.wait(timeout=(SECONDS if mode == "release" else 10) + 60)
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGTERM)
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(child.pid, signal.SIGKILL)
                        child.wait()
        elapsed = time.monotonic() - start
        log_text = (folder / "run.log").read_text(errors="replace")
        counts = re.findall(r"^stat::number_of_executed_units:\s+(\d+)$", log_text, re.M)
        executions = int(counts[0]) if len(counts) == 1 else 0
        passed = (code == 0 and executions > 0 and not any(artifacts.iterdir())
                  and source() == digest and sha(folder / "binary") == binary_hash
                  and identity() == commit)
        if mode == "release":
            passed = passed and not command(["git", "status", "--porcelain", "--untracked-files=all"])
        record = dict(target=target, source=digest, commit=commit, host=host, rustc=rustc,
                      cargo_fuzz=CARGO_FUZZ, mode=mode, seconds=SECONDS if mode == "release" else 10,
                      elapsed=elapsed, executions=executions, status="PASS" if passed else "FAIL",
                      binary_sha256=binary_hash, log_sha256=sha(folder / "run.log"),
                      corpus_sha256=corpus_hash(corpus))
        write_json(folder / "result.json", record)
        if not passed:
            raise ValueError(f"{target} failed; inspect local logs in {folder}")
        if mode == "release":
            validated(record, target, digest, commit=commit)
            write_json(base / "pass.json", {"attempt": attempt})
        print(f"{target}: {mode} PASS; executions={executions}; seconds={elapsed:.1f}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action", choices=("smoke", "start", "scheduler", "worker", "status", "verify", "bundle")
    )
    parser.add_argument("--target", choices=(*GROUPS, *TARGETS), default="all")
    parser.add_argument(
        "--jobs", type=int, default=1,
        help="maximum simultaneous fixed campaigns for start/scheduler/smoke (1-16)",
    )
    parser.add_argument("--expect-commit")
    args = parser.parse_args()
    if not 1 <= args.jobs <= 16:
        parser.error("--jobs must be between 1 and 16")
    if args.jobs != 1 and args.action not in ("start", "scheduler", "smoke"):
        parser.error("--jobs applies only to start, scheduler or smoke")
    commit, digest = identity(args.expect_commit), source()
    targets = selected(args.target)
    if args.action == "bundle":
        print(bundle(args.target, digest))
        return
    if args.action == "start":
        if command(["git", "status", "--porcelain", "--untracked-files=all"]):
            raise ValueError("commit changes before a release campaign")
        STATE.mkdir(parents=True, exist_ok=True)
        log = STATE / ("launcher-" + uuid.uuid4().hex + ".log")
        with log.open("x") as output:
            child = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "scheduler",
                                      "--target", args.target, "--jobs", str(args.jobs),
                                      "--expect-commit", commit],
                                     cwd=ROOT, stdout=output, stderr=output,
                                     stdin=subprocess.DEVNULL, start_new_session=True)
        print(json.dumps({"pid": child.pid, "jobs": args.jobs, "targets": list(targets),
                          "source": digest, "log": str(log)}))
        return
    if args.action == "scheduler":
        schedule(targets, args.jobs, commit)
        return
    if args.action == "smoke" and args.jobs > 1:
        schedule(targets, args.jobs, commit, "smoke")
        return
    if args.action == "worker" and len(targets) != 1:
        raise ValueError("a worker must select exactly one campaign")
    for target in targets:
        if args.action in ("status", "verify"):
            try:
                record = verify(target, digest)
                print(f"{target}: release PASS ({record['executions']} executions)")
            except (OSError, ValueError, KeyError):
                if args.action == "verify":
                    raise ValueError(f"{target}: no verified release result for current sources")
                print(f"{target}: {progress(target, digest)}")
        else:
            run(target, "release" if args.action == "worker" else "smoke", digest, commit)


if __name__ == "__main__":
    def interrupted(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit("Interrupted; incomplete attempts never qualify. Start again to retry.")
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error))
