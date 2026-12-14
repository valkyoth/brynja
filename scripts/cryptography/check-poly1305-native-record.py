"""Check retained native runs against the candidate inputs; do not claim a new execution."""
import hashlib
from pathlib import Path
import re
import tomllib

from poly1305_native_replay import ROOT, TARGETS, VERSIONS

RECORD = ROOT / 'assurance/poly1305/v0.31.2-native.tsv'
RV64 = 'riscv64gc-unknown-linux-gnu'


def source_digest(root):
    paths = set()
    for crate in ('core', 'crypto-cpu', 'mac-poly1305', 'cipher-chacha', 'aead-chacha20poly1305'):
        base = root / 'crates' / ('brynja-' + crate)
        paths.add(base / 'Cargo.toml')
        paths.update((base / 'src').rglob('*'))
        paths.update(base.glob('build.rs'))
    for fixture in ('poly1305', 'chacha20poly1305'):
        base = root / 'assurance' / fixture
        paths.update(base / name for name in ('Cargo.toml', 'Cargo.lock'))
        for folder in ('src', 'tests', 'examples'):
            paths.update(p for p in (base / folder).rglob('*') if '__pycache__' not in p.parts)
    paths.update(root / p for p in (
        'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'rfc/rfc8439.txt',
        'crates/brynja-mac-poly1305/tests/data/rfc8439.tsv',
        'scripts/cryptography/check-chacha20poly1305-vectors.py',
        'scripts/cryptography/poly1305_native_replay.py',
        'scripts/cryptography/check-poly1305-packages.py', 'scripts/hkdf/check-hkdf-public-api.py'))
    h = hashlib.sha256()
    for path in sorted(paths):
        if path.is_symlink():
            raise ValueError(f'unexpected linked input: {path}')
        if not path.is_dir():
            h.update(path.relative_to(root).as_posix().encode() + b'\0' + hashlib.sha256(path.read_bytes()).digest())
    return h.hexdigest()


def validate(record, source, release):
    header, *lines = record.splitlines()
    # At v0.31.3 and v0.32.0 only Cargo.lock changed in the covered inputs.
    # Bind each exception to its release AND complete input digest. No new run.
    carry_forward = {
        ('0.31.3', 'c689dd0beb6347fcde2eef3ef9542e8b95fe8b3efe7894b519ff59c280392a69'),
        ('0.32.0', '278ab70c85387edc5c384d45761fc048cedae0c99b6b912c80e1ebcd56f9c6ec'),
        # Only the facade version changed in Cargo.lock; no covered source changed.
        ('0.32.1', '7b255622f086cd6651e84dfa249d89e95039f355e0b5c7edeaef25f0ecd45b20'),
        ('0.32.2', 'b6b8b609341b33c56f21e18243f7403273f2a394902026ed7928cce13fbc5439'),
        # Root lockfile: facade version and unpublished field leaf only.
        ('0.33.0', '18a6c08914bd8b05d9611b4478c82737fd56f74013bbcc724a86aeb24e9295ce'),
        # Default toolchain bumped; the native replay explicitly selects 1.90.0
        # and 1.100.0. Neither the isolated replay graph nor kernels changed.
        # Root manifest/lock changes only affect the facade and separate
        # sanitization adapter. The shared HKDF package helper advances only
        # its consumer matrix and CLI help. The Poly1305 packager keeps the
        # original endpoints explicitly; native build and replay are unchanged.
        # This is NOT a native observation on 1.100.1.
        ('0.33.1', 'b4923bd3e22acc8c3efddea2e7a75e23c656b516f6efa3442fdaa9089b0ea184'),
        # Only the facade version in the root lockfile changed, not the native graph.
        ('0.33.2', '79fc146160a8bc0f5c805c39cf16c77d02142ba59c00c7d913fa91c3265e04c2'),
        # DER/PKI graph and facade version in the root manifest/lock; the HKDF
        # archive helper adds DER to its facade list and requires the DER-only
        # reader_contract.rs test. No Poly1305 code, isolated fixture lock,
        # native toolchain or recorded binary changed.
        ('0.34.0', 'ae905d30d558c0be334730700c86d5ddf9bf126640a20a78f219469dd63c59ca'),
        # Only the facade version changed in the covered root lockfile.
        # No Poly1305 source, replay fixture or native executable changed.
        ('0.34.1', '5e1837ae0296b771e20b3257f67c29246518091101625d3083295967d4cf010e'),
        # DER basic codecs are outside this closure. Only the facade version
        # in the root lockfile changed; these are retained, not new runs.
        ('0.34.2', 'f300961417ff63be0c8a50009d8df58c166b7cde65bfbaac5ecd75904f997365'),
        # While release metadata still identifies v0.34.2, cc80e388 changes
        # only the DER-specific include policy in the shared HKDF packager.
        # Substituting the tagged helper reproduces the preceding digest.
        ('0.34.2', 'bc8e3562d620a3c0fe1700add745e796f9c3fe6b148daf6b4a392c42634d0066'),
        # Same reviewed DER-only helper. Relative to the row above the
        # only input change is brynja 0.34.2 -> 0.34.3 in Cargo.lock.
        ('0.34.3', '959c858a4c0792d33b7f8af53a504bba87e1e70c36f2edca587c64955674960b'),
        # Facade version in Cargo.lock and a DER-only REFERENCE.md check
        # in the shared packager. No Poly1305 graph or replay changes.
        ('0.34.4', 'e8d400c93924bf2c831e7b64cc8964d5aa3c33e1ad5a5f0d1150211dd3f99fd0'),
        # Cargo.lock only: facade version and DER's optional core edge.
        # Neither is in the Poly1305 replay graph. Retain the native record.
        ('0.34.5', 'dc5ecf397574d87f0de587dfad7451833096908f2e44081c94a5f2b3203425af'),
        # Only the facade version changed in Cargo.lock; replay inputs otherwise unchanged.
        ('0.34.6', '364d1e7c249aae6f51efaad9041660be29b2bc7056a2b2cd8af3098bb0b96397'),
        # The workspace graph adds only the ASN.1/BER packages and DER edge,
        # plus a facade version. The packaging helper adds ASN.1 to that
        # facade and checks only its payload. No native replay inputs changed.
        ('0.34.7', '920eb6d55651d5826324cd3690748be9b9e9f1d99613ea88208ecc13f2d99c18'),
        # Facade version in Cargo.lock and a module split under crypto-cpu/src/aes.
        # The replay graph does not enable aes-static-execution. No new native run.
        ('0.34.8', 'e9f320e017a14ab491320b5446ca5913a97a322d81176126e84fb6289bd6d6b4'),
        # Cargo.lock only: facade version and BER's optional core edge.
        ('0.34.9', '6070c77486d4db8bdd34628eb2eccc68a1509de2b97ef292643ea5a57b3143e6'),
        # New optional facade BER dependency in workspace manifest, lock and
        # modern package helper only. Native kernels and replay graph unchanged.
        ('0.34.10', '8143321a9d0910408583cdfbdd927c59ef31e0310877a8e9b433a6eb3d110698'),
        # Facade version and standalone CER in the lock, plus its separate
        # archive include list. No change to Poly1305, its replay or dependencies.
        ('0.35.0', '6554ac99713ac46c7b1552e72bf8e761e37d9c52acf18eb5582de7eec4469b16'),
        # Only the facade version and CER's optional core edge moved in
        # Cargo.lock. No Poly1305 code, fixtures or build inputs changed.
        ('0.35.1', '25ffb73dc775e4eb5f3b98af9fe53e0969bae5c62ae900221742ec48401532dc'),
        # Optional CER facade edge, facade version and its archive list only.
        # No Poly1305 replay graph, source or native executable changed.
        ('0.35.2', 'c97face4db56b04fbac4507e5a7d0575e90ad9c5e99970a21885cfcf730806b9'),
        # Public version pins (including CPU and ChaCha20), and HKDF-only
        # consumer probes. Same native kernels, fixture source and archive
        # helpers. These remain historical results, not new measurements.
        ('0.35.3', 'ad20ab7515c6d24a6ee277913b190dba92e78567ba013ca8d12190b784340e4c'),
        # Only the facade version and a dependency-free schema leaf in
        # Cargo.lock differ from v0.35.3. Neither enters this replay.
        ('0.36.0', '165c603b499ff4990a7139ac972176d4b0a732e3e5f2b17275f93f460ed99375'),
    }
    if (release, source) in carry_forward:
        source = 'b23c9a46c3dfcdf8dee521f58fccd57a07539d1e5c868b1c2ed8d67fe15dc355'
    if header != 'source-sha256 ' + source:
        raise ValueError('production or replay inputs changed: reopen native evidence')
    expected = {(target, version) for target in (*TARGETS, RV64) for version in VERSIONS}
    seen = set()
    windows = {}
    denied = {}
    for line in lines:
        target, version, vectors, other = line.split()
        if target == 'no-avx2':
            if version != 'x86_64-pc-windows-msvc' or vectors not in VERSIONS or vectors in denied:
                raise ValueError('unexpected or duplicate Windows denial control')
            denied[vectors] = other
            continue
        if (target, version) not in expected:
            raise ValueError('unexpected or duplicate native observation')
        expected.remove((target, version))
        if target == 'x86_64-pc-windows-msvc':
            windows[version] = other
        for artifact in (vectors, other):
            if not re.fullmatch('[0-9a-f]{64}', artifact) or artifact in seen:
                raise ValueError('invalid or reused executable digest')
            seen.add(artifact)
    if expected:
        raise ValueError('missing native platform/compiler observation')
    if set(denied) != set(VERSIONS) or denied != windows:
        raise ValueError('missing or mismatched Windows same-binary AVX2 denial')


if __name__ == '__main__':
    validate(RECORD.read_text(), source_digest(ROOT), tomllib.loads((ROOT / 'release-crates.toml').read_text())['release']['version'])
    print('Retained v0.31.2 native MAC/paired records match reviewed inputs: 5 platforms, both endpoints; RV64 standalone only.')
