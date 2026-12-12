"""Register AWS/native builders and manage Brynja's fixed DER campaigns."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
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
KNOWN_HOSTS = campaign.ROOT / "target/codec-fuzz-known-hosts"
REMOTE_ACTIONS = ("start", "status", "verify", "bundle")
ACTIONS = ("register", "list", "prepare", "launch", "start", "status", "verify",
           "collect")
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*")
USER = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")


@dataclass(frozen=True)
class Builder:
    destination: str
    checkout: str
    ssh_options: tuple[str, ...]
    scp_options: tuple[str, ...]


def read_config():
    if CONFIG.is_symlink():
        raise ValueError("refusing a linked builder configuration")
    if not CONFIG.exists():
        return {}
    value = json.loads(CONFIG.read_text())
    if not isinstance(value, dict):
        raise ValueError("builder configuration must be an object")
    return value


def save_config(config):
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    if CONFIG.is_symlink():
        raise ValueError("refusing a linked builder configuration")
    temporary = CONFIG.with_suffix(".tmp")
    with temporary.open("x") as output:
        json.dump(config, output, sort_keys=True, indent=2)
        output.write("\n")
    temporary.chmod(0o600)
    temporary.replace(CONFIG)


def fingerprint(key_line):
    output = subprocess.check_output(
        ["ssh-keygen", "-lf", "-", "-E", "sha256"], input=key_line,
        text=True, stderr=subprocess.STDOUT, timeout=10,
    )
    match = re.search(r"\b(SHA256:[A-Za-z0-9+/]{43})\b", output)
    if match is None:
        raise ValueError("could not read the ED25519 host fingerprint")
    return match.group(1)


def register(name, host, user, port, key, checkout, expected):
    if (not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name)
            or HOST.fullmatch(host) is None or ".." in host or host.startswith("-")
            or USER.fullmatch(user) is None or isinstance(port, bool) or not 1 <= port <= 65535
            or FINGERPRINT.fullmatch(expected) is None
            or not re.fullmatch(r"/[A-Za-z0-9_./-]+/brynja", checkout)
            or ".." in Path(checkout).parts):
        raise ValueError("invalid builder name, address, user, port, fingerprint or checkout")
    key_path = key.expanduser().resolve()
    if key_path.is_symlink() or not key_path.is_file():
        raise ValueError("SSH private key must be an existing regular file")
    scan = subprocess.check_output(
        ["ssh-keyscan", "-p", str(port), "-T", "10", "-t", "ed25519", host],
        text=True, stderr=subprocess.DEVNULL, timeout=15,
    )
    lines = [line for line in scan.splitlines()
             if line and not line.startswith("#") and " ssh-ed25519 " in line]
    expected_host = host if port == 22 else f"[{host}]:{port}"
    if (len(lines) != 1 or lines[0].split()[0] != expected_host
            or fingerprint(lines[0] + "\n") != expected):
        raise ValueError("live ED25519 key does not match the supplied trusted fingerprint")
    config = read_config()
    config[name] = {
        "host": host, "user": user, "port": port, "key": str(key_path),
        "checkout": checkout, "fingerprint": expected, "host_key": lines[0],
    }
    save_config(config)
    print(f"Registered {name}: {user}@{host}:{port}; {expected}")


def managed_known_hosts(name, row):
    KNOWN_HOSTS.mkdir(parents=True, exist_ok=True)
    if KNOWN_HOSTS.is_symlink():
        raise ValueError("refusing a linked managed known-hosts directory")
    path = KNOWN_HOSTS / name
    line = row["host_key"] + "\n"
    if fingerprint(line) != row["fingerprint"]:
        raise ValueError("stored host key and fingerprint disagree")
    temporary = path.with_suffix(".tmp")
    if temporary.exists():
        temporary.unlink()
    with temporary.open("x") as output:
        output.write(line)
    temporary.chmod(0o600)
    temporary.replace(path)
    return path


def builder(config, name):
    row = config[name]
    if set(row) == {"ssh_alias", "checkout"}:
        alias, checkout = row["ssh_alias"], row["checkout"]
        if (not isinstance(alias, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", alias)):
            raise ValueError("invalid SSH alias")
        common = ("-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                  "-o", "ConnectTimeout=10", "-o", "ClearAllForwardings=yes",
                  "-o", "ForwardAgent=no")
        result = Builder(alias, checkout, common, common)
    else:
        expected = {"host", "user", "port", "key", "checkout", "fingerprint", "host_key"}
        if set(row) != expected:
            raise ValueError("registered builder fields changed")
        host, user, port = row["host"], row["user"], row["port"]
        key = Path(row["key"])
        if (HOST.fullmatch(host) is None or USER.fullmatch(user) is None
                or isinstance(port, bool) or not 1 <= port <= 65535
                or key.is_symlink() or not key.is_file()):
            raise ValueError("registered SSH endpoint is invalid")
        known = managed_known_hosts(name, row)
        common = ("-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                  "-o", f"UserKnownHostsFile={known}", "-o", "GlobalKnownHostsFile=/dev/null",
                  "-o", "ConnectTimeout=10", "-o", "ClearAllForwardings=yes",
                  "-o", "ForwardAgent=no", "-o", "IdentitiesOnly=yes", "-i", str(key))
        result = Builder(f"{user}@{host}", row["checkout"],
                         (*common, "-p", str(port)), (*common, "-P", str(port)))
    if (not isinstance(result.checkout, str)
            or not re.fullmatch(r"/[A-Za-z0-9_./-]+/brynja", result.checkout)
            or ".." in Path(result.checkout).parts):
        raise ValueError("builder checkout must be an absolute path ending in brynja")
    return result


def remote_command(checkout, action, target, commit):
    if action not in REMOTE_ACTIONS or not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("invalid action or commit")
    campaign.selected(target)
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


def prepare_command(checkout, commit):
    """Fixed bootstrap: official Brynja, one commit, pinned tools and lockfile."""
    code = (
        "import os,pathlib,shutil,subprocess,sys; "
        f"p=pathlib.Path({checkout!r}); fresh=not p.exists(); "
        "p.parent.mkdir(parents=True,exist_ok=True); "
        f"((not fresh) or subprocess.run(['git','clone','--no-checkout',{campaign.ORIGINS[0]!r},str(p)],check=True)) and None; "
        "os.chdir(p); "
        f"subprocess.check_output(['git','remote','get-url','origin'],text=True).strip() in {campaign.ORIGINS!r} or sys.exit('wrong project'); "
        "(fresh or not subprocess.check_output(['git','status','--porcelain','--untracked-files=all'],text=True).strip()) or sys.exit('dirty checkout'); "
        f"subprocess.run(['git','fetch','--depth','1','origin',{commit!r}],check=True); "
        f"subprocess.run(['git','checkout','--detach',{commit!r}],check=True); "
        f"subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()=={commit!r} or sys.exit('wrong commit'); "
        "all(shutil.which(x) for x in ('cc','c++','git','python3','rustup')) or sys.exit('missing required builder tool'); "
        "os.environ['PATH']=os.path.expanduser('~/.cargo/bin')+os.pathsep+os.environ.get('PATH',''); "
        f"subprocess.run(['rustup','toolchain','install',{campaign.NIGHTLY!r},'--profile','minimal'],check=True); "
        f"subprocess.run(['rustup','component','add','rust-src','--toolchain',{campaign.NIGHTLY!r}],check=True); "
        "v=subprocess.run(['cargo','fuzz','--version'],text=True,capture_output=True); "
        f"(v.returncode==0 and v.stdout.strip()=={campaign.CARGO_FUZZ!r}) or "
        f"subprocess.run(['cargo','+{campaign.NIGHTLY}','install','cargo-fuzz','--version',{campaign.CARGO_FUZZ.split()[-1]!r},'--locked','--force'],check=True); "
        f"subprocess.run(['cargo','+{campaign.NIGHTLY}','fetch','--locked','--manifest-path','assurance/der-fuzz/Cargo.toml'],check=True); "
        "not subprocess.check_output(['git','status','--porcelain','--untracked-files=all'],text=True).strip() or sys.exit('bootstrap changed checkout')"
    )
    return "python3 -c " + shlex.quote(code)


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
    for name in targets:
        base = destination / digest / name
        attempt = json.loads((base / "pass.json").read_text())["attempt"]
        if not re.fullmatch(r"[a-f0-9]{32}", attempt):
            raise ValueError("invalid evidence attempt")
        (base / attempt / "artifacts").mkdir(exist_ok=True)
        (base / attempt / "corpus").mkdir(exist_ok=True)
        campaign.verify(name, digest, destination)


def invoke(connection, action, target, commit, *, timeout=60):
    subprocess.run(["ssh", "-T", *connection.ssh_options, connection.destination,
                    remote_command(connection.checkout, action, target, commit)],
                   cwd=campaign.ROOT, check=True, timeout=timeout)


def prepare(connection, commit):
    subprocess.run(["ssh", "-T", *connection.ssh_options, connection.destination,
                    prepare_command(connection.checkout, commit)],
                   cwd=campaign.ROOT, check=True, timeout=1800)


def collect(connection, target, commit):
    invoke(connection, "bundle", target, commit)
    digest = campaign.source()
    campaign.STATE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="collect-", dir=campaign.STATE) as tmp:
        root = Path(tmp)
        archive = root / "evidence.tar.gz"
        remote = f"{connection.checkout}/target/codec-fuzz/export-{digest}-{target}.tar.gz"
        subprocess.run(["scp", *connection.scp_options,
                        connection.destination + ":" + remote, str(archive)],
                       check=True, timeout=600)
        extracted = root / "validated"
        extracted.mkdir()
        unpack(archive, extracted, digest, campaign.selected(target))
        for name in campaign.selected(target):
            incoming = extracted / digest / name
            attempt = json.loads((incoming / "pass.json").read_text())["attempt"]
            destination = campaign.STATE / digest / name
            destination.mkdir(parents=True, exist_ok=True)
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=ACTIONS)
    parser.add_argument("builder", nargs="?")
    parser.add_argument("--target", choices=("all", *campaign.TARGETS), default="all")
    parser.add_argument("--host")
    parser.add_argument("--user", default="ubuntu")
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--key", type=Path)
    parser.add_argument("--fingerprint")
    parser.add_argument("--checkout", default="/home/ubuntu/brynja")
    args = parser.parse_args()
    if args.action == "list":
        for name, row in sorted(read_config().items()):
            if "ssh_alias" in row:
                print(f"{name}: alias={row['ssh_alias']} checkout={row['checkout']}")
            else:
                print(f"{name}: {row['user']}@{row['host']}:{row['port']} "
                      f"fingerprint={row['fingerprint']} checkout={row['checkout']}")
        return
    if args.builder is None:
        parser.error("builder name is required")
    if args.action == "register":
        if not all((args.host, args.key, args.fingerprint)):
            parser.error("register requires --host, --key and --fingerprint")
        register(args.builder, args.host, args.user, args.port, args.key,
                 args.checkout, args.fingerprint)
        return
    connection = builder(read_config(), args.builder)
    commit = campaign.identity()
    if args.action in ("prepare", "launch"):
        prepare(connection, commit)
        if args.action == "prepare":
            print(f"{args.builder}: prepared exact commit {commit}")
            return
    action = "start" if args.action == "launch" else args.action
    if action == "collect":
        collect(connection, args.target, commit)
    else:
        invoke(connection, action, args.target, commit)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Brynja fuzz manager: {error}")
