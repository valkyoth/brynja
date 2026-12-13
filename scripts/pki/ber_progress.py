"""Owned BER framing inventory. Only the package runner certifies test execution."""
from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'assurance/ber-foundation'
ASN1 = 'brynja-encoding-asn1'
BER = 'brynja-encoding-ber'
DER = 'brynja-encoding-der'
PKI = 'brynja-pki'
FRAMING = {
    '8.1.1.1–3': 'Reader::finish',
    '8.1.1.4–5': 'Reader::advance',
    '8.1.2.1–3': 'Header::begin',
    '8.1.2.4': 'Header::extend',
    '8.1.2.5': 'Reader::begin',
    '8.1.3.1–2': 'Header::extend',
    '8.1.3.3–4': 'Reader::enter',
    '8.1.3.5': 'Header::extend',
    '8.1.3.6': 'Reader::advance',
    '8.1.4': 'Reader::admit',
    '8.1.5': 'Reader::close',
    'limits': 'Reader::consume',
    'stack': 'Reader::close',
}
# The two alternative syntaxes and useful types do not have a one-to-one
# correspondence with tags. In particular 8, 16 and 17 all have two owners.
TYPED = {
    '8.1.2.6–7': 'schema',
    '8.2': '1', '8.3': '2', '8.4': '10', '8.5': '9', '8.6': '3',
    '8.7': '4', '8.8': '5', '8.9': '16', '8.10': '16', '8.11': '17',
    '8.12': '17', '8.13': 'schema', '8.14': 'schema', '8.15': 'schema',
    '8.16': '8', '8.17': '11', '8.18': '8', '8.19': '6', '8.20': '13',
    '8.21': '35', '8.22': '36', '8.23': '12,18,19,20,21,22,25,26,27,28,30',
    '8.24': '29', '8.25': '7,23,24', '8.26.1': '14', '8.26.2': '31',
    '8.26.3': '32', '8.26.4': '33', '8.26.5': '34',
}
SUITES = {'asn1_contents': (ASN1, 'contents', 5), 'ber_framing': (BER, 'framing', 12)}


def test_names(source):
    return set(re.findall(r'^#\[test\]\nfn (\w+)\(', source, re.MULTILINE))


def inventory(document, witnesses):
    """Match the published clause tables to the reviewed reader boundary."""
    active, remaining, covered = {}, {}, set()
    for line in document.splitlines():
        if not line.startswith('| ') or line.startswith(('| X.690 ', '| --- ')):
            continue
        cells = [field.strip() for field in line.strip('|').split('|')]
        clause = cells[0]
        if not all(cells) or clause in active or clause in remaining:
            raise ValueError(f'empty or repeated BER rule: {clause}')
        if len(cells) == 5:
            _, _, reader, witness, _ = cells
            active[clause] = reader
            covered.add(witness)
        elif len(cells) == 4:
            remaining[clause] = cells[1]
        else:
            raise ValueError(f'unrecognized BER obligation: {clause}')
    if active != FRAMING or remaining != TYPED:
        raise ValueError('BER framing or deferred type ownership changed')
    if covered != witnesses:
        raise ValueError('BER rule and packaged test inventory disagree')


def boundaries(packages, root):
    """Reject optional, target-only and build edges, even when inactive."""
    deps = {'workspace': True}
    for name, edges in ((ASN1, {}), (BER, {ASN1: deps}), (DER, {ASN1: deps,
                         'brynja-core': {'workspace': True, 'optional': True}}), (PKI, {DER: deps})):
        manifest = packages[name]
        features = {'default': []}
        if name == DER:
            features['secret-output'] = ['dep:brynja-core']
        if (manifest.get('dependencies', {}) != edges or manifest['features'] != features
                or {'target', 'build-dependencies', 'dev-dependencies'} & manifest.keys()
                or 'build' in manifest['package']):
            raise ValueError(f'codec boundary changed: {name}')
        if name in (DER, ASN1):
            required = {'path': f'crates/{name}', 'version': '=' + manifest['package']['version']}
            if root['workspace']['dependencies'].get(name) != required:
                raise ValueError(f'expected exact local codec owner: {name}')


def load():
    manifests = {}
    for name in (ASN1, BER, DER, PKI):
        folder = ROOT / 'crates' / name
        manifests[name] = tomllib.loads((folder / 'Cargo.toml').read_text())
        if (folder / 'build.rs').exists():
            raise ValueError(f'implicit codec build script: {name}')
        if name in (ASN1, BER):
            lib = (folder / 'src/lib.rs').read_text()
            if not {'#![no_std]', '#![forbid(unsafe_code)]'} <= set(lib.splitlines()):
                raise ValueError(f'no_std contract changed: {name}')
    boundaries(manifests, tomllib.loads((ROOT / 'Cargo.toml').read_text()))
    required = {}
    for target, (name, suite, count) in SUITES.items():
        path = ROOT / 'crates' / name / 'tests' / (suite + '.rs')
        required[target] = test_names(path.read_text())
        if len(required[target]) != count:
            raise ValueError(f'check packaged {suite} test inventory')
    inventory((FOLDER / 'README.md').read_text(), required['ber_framing'])
    return required
