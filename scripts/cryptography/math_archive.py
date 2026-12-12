"""Set up isolated, offline archive consumers for unpublished arithmetic leaves."""
import contextlib
import json
import os
from pathlib import Path
import runpy
import shutil
import tomllib

ROOT = Path(__file__).resolve().parents[2]
ENDPOINTS = ('1.90.0', '1.100.1')


def require_archive_graph(info, manifests):
    packages = info['packages']
    if (len(packages) != len(manifests) or {p['name'] for p in packages} != manifests.keys()
            or any(p['source'] is not None or Path(p['manifest_path']).resolve() != manifests[p['name']]
                   for p in packages)):
        raise ValueError('consumer did not resolve exclusively to the fixture and the two archives')


@contextlib.contextmanager
def archived_math(leaf, fixture, consumer_name, *, companion='brynja-core', extra=()):
    helpers = runpy.run_path(str(ROOT / 'scripts/hkdf/check-hkdf-public-api.py'))
    run = helpers['run']
    with helpers['cargo_environment'].private_directory(ROOT) as temporary:
        root = Path(temporary)
        env = helpers['isolated_env'](root)
        # The workspace packer uses the local offline index. The external
        # consumer gets an initially empty Cargo home; only the archives resolve.
        packing = dict(env, CARGO_HOME=os.environ.get('CARGO_HOME', str(Path.home() / '.cargo')))
        names = (leaf, companion, *extra)
        run(['cargo', '+' + ENDPOINTS[-1], 'package', '--locked', '--offline', '--allow-dirty',
             '--no-verify', *[arg for name in names for arg in ('-p', name)]], ROOT, packing)
        consumer = root / 'consumer'
        shutil.copytree(fixture / 'src', consumer / 'src')
        shutil.copyfile(fixture / 'Cargo.toml', consumer / 'Cargo.toml')
        manifests = {consumer_name: consumer / 'Cargo.toml'}
        patches = []
        for name in names:
            version = tomllib.loads((ROOT / 'crates' / name / 'Cargo.toml').read_text())['package']['version']
            prefix = f'{name}-{version}'
            helpers['unpack'](root / 'target/package' / (prefix + '.crate'), root / 'unpacked', prefix)
            path = root / 'unpacked' / prefix
            manifests[name] = path / 'Cargo.toml'
            patches.extend(['--config', f'patch.crates-io.{name}.path=' + json.dumps(str(path))])
        yield helpers, consumer, env, patches, manifests
