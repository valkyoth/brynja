"""Shared graph, suite and import contracts for the package-only X.690 checks."""
from pathlib import Path

from ber_matrix import BER, CORE, ENDPOINTS, FACADE, SHARED

CER = 'brynja-encoding-cer'
DER = 'brynja-encoding-der'
PUBLIC = {'canonical::' + name for name in (
    'primitive_answers', 'collection_order', 'streaming_thresholds', 'typed_rejections',
)}
GUARDED = {'guarded::integer_handoff', 'guarded::late_failure_clears_workspaces'}
JOINT = {'joint::syntax_selection', 'joint::sequence_forms', 'joint::jis_c6225'}
STRICT = {'strict_pki'}
ROUTES = {
    'baseline': STRICT,
    'direct': PUBLIC,
    'direct-secret': PUBLIC | GUARDED,
    'facade': PUBLIC | STRICT,
    'facade-secret': PUBLIC | STRICT | GUARDED,
    'joint': PUBLIC | JOINT,
    'joint-facade': PUBLIC | STRICT | JOINT,
    'joint-secret': PUBLIC | STRICT | GUARDED | JOINT,
}
SUITES = {'x690_' + key.replace('-', '_'): len(value) for key, value in ROUTES.items()}

def graph(info, root, route):
    """No registry fallback, accidental direct import or codec feature unification."""
    if route not in ROUTES:
        raise ValueError(f'unknown X.690 route: {route}')
    tests = ROUTES[route]
    facade = STRICT <= tests
    guarded = GUARDED <= tests
    joint = JOINT <= tests
    names = FACADE.copy() if facade else {SHARED}
    imports = {'brynja'} if facade else {CER}
    features = set()
    if route != 'baseline':
        names.add(CER)
        features.add('cer')
    if guarded:
        names.add(CORE)
        if not facade:
            imports.add(CORE)
        features.add('cer-secret-output')
    if joint:
        names.update((BER, DER))
        imports.add(DER)
        if not facade:
            imports.add(BER)
        features.add('ber')
    expected = {name: root / 'vendor' / name / 'Cargo.toml' for name in names}
    expected['x690-acceptance'] = root / 'Cargo.toml'
    packages = {p['id']: p for p in info['packages']}
    nodes = {node['id']: node for node in info['resolve']['nodes']}
    actual = {p['name'] for p in packages.values()}
    if (nodes.keys() != packages.keys() or len(packages) != len(expected)
            or len(info['packages']) != len(packages) or len(info['resolve']['nodes']) != len(nodes)
            or actual != expected.keys()):
        raise ValueError(f'{route}: wrong X.690 graph: {expected.keys() ^ actual}')
    edges = {
        'x690-acceptance': imports, BER: {SHARED}, DER: {SHARED},
        CER: {SHARED, CORE} if guarded else {SHARED}, SHARED: set(),
    }
    allowed = {'brynja': features, BER: set(), DER: set(), SHARED: set(), 'brynja-pki': set(),
               CER: {'secret-output'} if guarded else set()}
    for key, package in packages.items():
        name = package['name']
        if package['source'] is not None or Path(package['manifest_path']).resolve() != expected[name]:
            raise ValueError(f'{route}: non-archive dependency {name}')
        flags = set(nodes[key]['features']) - {'default'}
        if name in allowed and flags != allowed[name]:
            raise ValueError(f'{route}: unexpected {name} features: {flags}')
        dependencies = {packages[dep]['name'] for dep in nodes[key]['dependencies']}
        if name in edges and dependencies != edges[name]:
            raise ValueError(f'{route}: unexpected {name} dependencies: {dependencies}')


def passed(route, output):
    expected = ROUTES[route]
    lines = output.splitlines()
    tests = [line[5:-7] for line in lines if line.startswith('test ') and line.endswith(' ... ok')]
    summary = f'test result: ok. {len(expected)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;'
    if sorted(tests) != sorted(expected) or sum(line.startswith(summary) for line in lines) != 1:
        raise ValueError(f'{route}: incomplete X.690 tests: {expected ^ set(tests)}')
