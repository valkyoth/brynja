"""Start/query Brynja's fixed codecs on an explicitly configured SSH builder."""
import argparse
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile

import codec_fuzz as campaign

CONFIG = campaign.ROOT / "target/codec-fuzz-builders.json"
ACTIONS = ("start", "status", "verify", "bundle")


def unpack(archive, destination, digest, targets):
    """Extract only regular campaign evidence, never code, links or devices."""
    seen = set()
    total = 0
    with tarfile.open(archive, "r:gz") as source:
        members = source.getmembers()
        if len(members) > 50000:
            raise ValueError("too many evidence files")
        for item in members:
            parts = item.name.split("/")
            if (not item.isfile() or item.name in seen or len(parts) not in (3, 4, 5)
                    or parts[0] != digest or parts[1] not in targets
                    or any(p in ("", ".", "..") for p in parts)
                    or any(not re.fullmatch(r"[a-zA-Z0-9_.-]+", p) for p in parts)):
                raise ValueError("invalid evidence member")
            if len(parts) == 3:
                if parts[2] != "pass.json":
                    raise ValueError("invalid evidence pointer")
            elif (not re.fullmatch(r"[a-f0-9]{32}", parts[2])
                  or (len(parts) == 5 and parts[3] not in ("corpus", "artifacts"))
                  or (len(parts) == 4 and parts[3] not in
                      ("run.log", "build.log", "result.json", "running.json", "binary"))):
                raise ValueError("unexpected evidence payload")
            total += item.size
            if total > 512 * 1024 * 1024:
                raise ValueError("oversized evidence bundle")
            seen.add(item.name)
        source.extractall(destination, members=members, filter="data")
    # Empty artifact directories aren't in the regular-file archive.
    for name in targets:
        base = destination / digest / name
        attempt = json.loads((base / "pass.json").read_text())["attempt"]
        if not re.fullmatch(r"[a-f0-9]{32}", attempt):
            raise ValueError("invalid evidence attempt")
        (base / attempt / "artifacts").mkdir(exist_ok=True)
        local_corpus = base / attempt / "corpus"
        local_corpus.mkdir(exist_ok=True)
        campaign.verify(name, digest, destination)


def builder(config, name):
    row = config[name]
    if set(row) != {"ssh_alias", "checkout"}:
        raise ValueError("builder needs only ssh_alias and checkout")
    alias, checkout = row["ssh_alias"], row["checkout"]
    if (not isinstance(alias, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", alias)
            or not isinstance(checkout, str)
            or not re.fullmatch(r"/[A-Za-z0-9_./-]+/brynja", checkout)
            or ".." in Path(checkout).parts):
        raise ValueError("use a configured SSH alias and an absolute Brynja checkout")
    return alias, checkout


def remote_command(checkout, action, target, commit):
    if action not in ACTIONS or not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("invalid action or commit")
    campaign.selected(target)
    # No generic command field. Only a fixed Python runner in the trusted checkout.
    code = (
        "import os,subprocess,sys; "
        f"os.chdir({checkout!r}); "
        f"subprocess.check_output(['git','remote','get-url','origin'],text=True).strip() in {campaign.ORIGINS!r} or sys.exit('wrong project'); "
        f"subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()=={commit!r} or sys.exit('wrong commit'); "
        "not subprocess.check_output(['git','status','--porcelain','--untracked-files=all'],text=True).strip() or sys.exit('dirty checkout'); "
        "os.environ['PATH']=os.path.expanduser('~/.cargo/bin')+os.pathsep+os.environ.get('PATH',''); "
        f"os.execvp('python3',['python3','scripts/assurance/codec_fuzz.py',{action!r},"
        f"'--target',{target!r},'--expect-commit',{commit!r}])"
    )
    return "python3 -c " + shlex.quote(code)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=(*ACTIONS, "collect"))
    parser.add_argument("builder")
    parser.add_argument("--target", choices=("all", *campaign.TARGETS), default="all")
    args = parser.parse_args()
    alias, checkout = builder(json.loads(CONFIG.read_text()), args.builder)
    commit = campaign.identity()
    # Never enroll host keys, install packages, fetch an arbitrary repo or enable forwarding.
    options = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                    "-o", "ConnectTimeout=10", "-o", "ClearAllForwardings=yes",
                    "-o", "ForwardAgent=no"]
    action = "bundle" if args.action == "collect" else args.action
    subprocess.run(["ssh", "-T", *options, alias,
                    remote_command(checkout, action, args.target, commit)],
                   cwd=campaign.ROOT, check=True, timeout=60)
    if args.action == "collect":
        digest = campaign.source()
        campaign.STATE.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="collect-", dir=campaign.STATE) as tmp:
            root = Path(tmp)
            archive = root / "evidence.tar.gz"
            remote = f"{checkout}/target/codec-fuzz/export-{digest}-{args.target}.tar.gz"
            subprocess.run(["scp", *options, alias + ":" + remote, str(archive)],
                           check=True, timeout=600)
            extracted = root / "validated"
            extracted.mkdir()
            unpack(archive, extracted, digest, campaign.selected(args.target))
            for name in campaign.selected(args.target):
                incoming = extracted / digest / name
                attempt = json.loads((incoming / "pass.json").read_text())["attempt"]
                destination = campaign.STATE / digest / name
                destination.mkdir(parents=True, exist_ok=True)
                # Never replace an attempt or a running worker's state.
                import fcntl
                with (destination / "lock").open("a") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    saved = destination / attempt
                    if not saved.exists():
                        shutil.copytree(incoming / attempt, saved)
                    campaign.verify(name, digest, extracted)
                    campaign.write_json(destination / "pass.json", {"attempt": attempt})
                    campaign.verify(name, digest)
            print("Collected verified Brynja campaign evidence; this is not independent attestation.")


if __name__ == "__main__":
    main()
