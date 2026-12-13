"""Shared expectations for the offline BER package consumer and hosted runs."""
from pathlib import Path

MSRV = '1.90.0'
ENDPOINTS = (MSRV, '1.100.1')
BER = 'brynja-encoding-ber'
SHARED = 'brynja-encoding-asn1'
CORE = 'brynja-core'
FACADE = {
    'brynja', 'brynja-crypto', CORE, 'brynja-protocol', 'brynja-tls',
    'brynja-tls12', 'brynja-tls13', 'brynja-tls13-handshake', 'brynja-pki',
    SHARED, 'brynja-encoding-der', 'brynja-hash-core', 'brynja-hash-sha2',
    'brynja-hash-sha3', 'brynja-hash-tuple', 'brynja-hash-parallel',
    'brynja-mac-hmac', 'brynja-mac-kmac',
}
PUBLIC = {
    'values::scalars', 'values::fragments', 'values::object_identifiers',
    'values::repertoires', 'values::clocks', 'structures::collections',
    'structures::choice_and_tags', 'structures::fields_and_defaults',
    'structures::open_values_and_opaque_policy', 'structures::associated_types',
    'boundaries::provisional_output', 'boundaries::short_writes',
    'boundaries::cumulative_limits',
}
GUARDED = {'guarded::private_integer', 'guarded::guarded_segments'}
STRICT = {'boundaries::strict_pki'}
ROUTES = {
    'direct': PUBLIC,
    'direct-secret': PUBLIC | GUARDED,
    'facade': PUBLIC | STRICT,
    'facade-secret': PUBLIC | STRICT | GUARDED,
}
SUITES = {'accept_' + key.replace('-', '_'): len(value) for key, value in ROUTES.items()}


def graph(info, root, route):
    """Match the active graph, not the set of packages available for patching."""
    if route not in (*ROUTES, 'baseline'):
        raise ValueError(f'unknown consumer route: {route}')
    names = {SHARED} if route.startswith('direct') else FACADE.copy()
    if route != 'baseline':
        names.add(BER)
    if route.endswith('-secret'):
        names.add(CORE)
    expected = {name: root / 'vendor' / name / 'Cargo.toml' for name in names}
    expected['ber-acceptance'] = root / 'Cargo.toml'
    packages = {p['id']: p for p in info['packages']}
    nodes = {node['id']: node for node in info['resolve']['nodes']}
    actual = {p['name'] for p in packages.values()}
    if (nodes.keys() != packages.keys() or len(packages) != len(expected)
            or actual != expected.keys()):
        raise ValueError(f'{route}: wrong BER archive graph: {expected.keys() ^ actual}')
    for key, p in packages.items():
        name = p['name']
        if p['source'] is not None or Path(p['manifest_path']).resolve() != expected[name]:
            raise ValueError(f'{route}: non-archive dependency {name}')
        flags = set(nodes[key]['features']) - {'default'}
        if name == BER:
            allowed = {'secret-output'} if route.endswith('-secret') else set()
            if flags != allowed:
                raise ValueError(f'{route}: unexpected BER features: {flags}')
        if name in (SHARED, 'brynja-encoding-der', 'brynja-pki') and flags:
            raise ValueError(f'{route}: ASN.1, DER and PKI must stay isolated')
        if name == 'brynja':
            allowed = {'baseline': set(), 'facade': {'ber'}, 'facade-secret': {'ber', 'ber-secret-output'}}
            if flags != allowed[route]:
                raise ValueError(f'{route}: unexpected facade features: {flags}')


def passed(route, output):
    expected = ROUTES[route]
    lines = output.splitlines()
    tests = [line[5:-7] for line in lines if line.startswith('test ') and line.endswith(' ... ok')]
    summary = f'test result: ok. {len(expected)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;'
    if sorted(tests) != sorted(expected) or sum(line.startswith(summary) for line in lines) != 1:
        raise ValueError(f'{route}: incomplete packaged tests: {expected ^ set(tests)}')
