"""Compiler and artifact selection shared by the two HKDF cleanup checks."""
import re


def compilers(family):
    if family == "legacy":
        return ("1.90.0", "1.99.1")
    if family == "modern":
        return ("1.90.0", "1.99.1", "1.100.1")
    raise ValueError("unknown HKDF family")


def artifacts(directory, stem):
    """Require one matching MIR, LLVM and assembly set from a fresh Cargo build."""
    root = directory / "target/x86_64-unknown-linux-gnu/release"
    package = stem.replace("_", "-")
    base = None
    result = {}
    for extension in ("mir", "ll", "s"):
        filename = f"{stem}-*.{extension}"
        paths = [*root.glob("deps/" + filename), *root.glob(f"build/{package}/*/out/{filename}")]
        if len(paths) != 1 or paths[0].is_symlink() or not paths[0].is_file():
            raise ValueError(f"missing or ambiguous {stem} {extension} artifact")
        path, = paths
        if base is not None and path.with_suffix("") != base:
            raise ValueError("mixed HKDF compiler artifacts")
        base = path.with_suffix("")
        result[extension] = path.read_text()
    return result


def require_marker(mir, method, identity):
    """A function named for SHA-3 must actually instantiate that marker."""
    functions = re.findall(r"^fn (?:modern::)?" + re.escape(method) + r"\(.*$", mir, re.M)
    markers = {m for signature in functions for m in re.findall(r"\bSha[0-9_]+\b", signature)}
    if len(functions) != 1 or markers != {identity.capitalize()}:
        raise ValueError("HKDF MIR algorithm mismatch: " + method)
