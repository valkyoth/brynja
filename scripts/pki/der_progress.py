"""v0.34.3 work queue. Only the archive gate verifies the recorded tests."""
import argparse
import hashlib
from pathlib import Path
import re
import runpy
import tomllib


ROOT = Path(__file__).resolve().parents[2]
VERSION = '0.34.3'
BASELINE = set('real strings iri date duration time registers A1 A2 A3 A4 A5 B1 B2 B3 B4'.split())
RULES = set('T1 T2 S1 A1a A2a A2b A2c A3a A4a A5a B1a B1b B1c B2a B2b B2c B3a B3b B4a'.split())
# Advance with reviewed closures. Editing a queue entry must not silently
# reopen completed work, discard a requirement or declare it out of scope.
CHECKPOINT = set('T1 T2 S1 A1a A2a A2b A2c A3a A4a A5a B1a B1c B2a B2b B2c B3a B3b B4a B1b'.split())
TAGS = {7, 9, 12, 14, *range(18, 29), *range(30, 37)}
EXTERNAL = 'tests::basic_codecs_preserve_type_and_exact_public_bytes'


# Preserve the original six-command agreement and require the new opt-in
# profile independently. These are additions to the frozen DER test set.
JAPAN_MARC = 'basic::registered::tests::japanese::japan_marc_cex_consumes_only_the_six_parameterless_controls'
JIS_PREFIX = 'basic::registered::tests::jis::jis_c6225_'
JIS_TESTS = {JIS_PREFIX + name for name in (
    'all_assigned_selectors', 'decimal_arity_and_selection',
    'follows_live_graphic_boundaries', 'patterns_obey_grid_scan_and_packing',
    'modes_are_scoped_to_values_and_definitions', 'large_operands_do_not_wrap_or_expand',
    'pattern_addresses_do_not_extend_text_charts',
)}
CEX = {
    'authority': 'ISO-IR 74 p. 7; JIS C 6225:1979 (X 0207:1979) §§2, 4–5, Table 4 and Annexes 1–2; NDL JAPAN/MARC 2002 note *2',
    'disposition': 'implemented',
    'test': JIS_PREFIX + 'all_assigned_selectors',
}


def check_standalone_lock(lock, versions):
    packages = lock['package']
    if (len(packages) != len(versions)
            or any('source' in p for p in packages)
            or {p['name']: p['version'] for p in packages} != versions):
        raise ValueError('standalone DER lock must contain only the exact DER, ASN.1 and core archives')


def check_der_baseline(output):
    # All 284 feature-inclusive library tests at v0.34.6, independent of run order.
    names = sorted(line[5:-7] for line in output.splitlines()
                   if line.startswith('test ') and line.endswith(' ... ok'))
    for test in JIS_TESTS:
        name = 'asn1::' + test
        if names.count(name) != 1:
            raise ValueError(f'packaged JIS CEX regression missing or repeated: {name}')
        names.remove(name)
    digest = hashlib.sha256('\n'.join(names).encode()).hexdigest()
    if digest != '2607eefbe10a1072c8055a8491c946acedc9b5798182d2dba9d3140d1b9f3944':
        raise ValueError('packaged DER library regression set changed')


def validate(records, inventory, *, strict=False, full=False):
    if set(records) != {'milestone', 'baseline', 'remaining', 'resolved'} or records['milestone'] != VERSION:
        raise ValueError('wrong DER progress schema or milestone')
    baseline, todo, done = (records[k] for k in ('baseline', 'remaining', 'resolved'))
    if (set(baseline) != BASELINE or set(todo) | set(done) != RULES or set(todo) & set(done)
            or set(done) != CHECKPOINT):
        raise ValueError('DER progress lost, duplicated or moved a checkpoint')
    if any(not isinstance(item, str) or not item.strip() for item in todo.values()):
        raise ValueError('empty DER task')
    tags = []
    for line in inventory.splitlines():
        if line.startswith('| '):
            fields = [v.strip() for v in line.strip('|').split('|')]
            if len(fields) == 5 and fields[3] == VERSION:
                tags.append(int(fields[0]))
    if sorted(tags) != sorted(TAGS):
        raise ValueError('DER extended tag ownership changed')
    names = list(baseline.values())
    for key, row in done.items():
        if (not isinstance(row, dict) or 'authority' not in row
                or not all(isinstance(s, str) and s.strip() for s in row.values())):
            raise ValueError(f'missing DER authority: {key}')
        if key == 'B1b':
            if row != CEX:
                raise ValueError('unreviewed DER CEX scope, authority or witness')
            names.append(JAPAN_MARC)
            names.extend(JIS_TESTS - {CEX['test']})
        elif (set(row) != {'authority', 'disposition', 'test'}
              or row['disposition'] not in ('implemented', 'not-applicable')):
            raise ValueError(f'missing DER disposition: {key}')
        names.append(row['test'])
    if (any(not isinstance(n, str) or not re.fullmatch(r'(?:[a-z0-9_]+::)+[a-z0-9_]+', n) for n in names)
            or len(names) != len(set(names))):
        raise ValueError('duplicate or invalid DER test name')
    if (strict or full) and todo:
        raise ValueError('v0.34.3 incomplete: ' + ', '.join(todo))
    return {'asn1::' + name for name in names}


def require_passes(names, lines):
    passed = {line for line in lines if line.startswith('test ') and line.endswith(' ... ok')}
    for name in sorted(names):
        if f'test {name} ... ok' not in passed:
            raise ValueError(f'missing packaged DER checkpoint: {name}')


def platform_report(data, milestone='0.34.3'):
    """Validate a frozen record, never infer a new native run."""
    consumer, pin = {
        '0.34.3': ('11', '05d6c3d86d6ee9e987c30118af259821bac3fa83fb91222e521ce58d664f9189'),
        '0.34.4': ('21', '9ed20d26b8c7de8a8f6b052c7cb49f082328c054f67044f770280fb358e0e6db'),
        '0.34.4-schema-update': ('21', '0d20aafcb6ca18cfa99f98b498dbc58a2923cc9087049e307321b1d69dc44607'),
        '0.34.4-open-pair': ('21', '97b0fba04ea89449708852ebe46525e554e5e1a23ebfb773def37038a095fe99'),
        '0.34.5': ('23', 'ae0ff1bc9356e9efde161bee6c8964b28dc1cc53a06d1e1de6183e7a2f9e07ba'),
        '0.34.6': ('28', '130886ab05dad332d3af71ba3dc002c15eb475cbf5c8d7f9fbe5ec9109507ae2'),
        '0.34.6-conformance': ('34', '3d9da29cbaf0f25631bb47ceb742081ca014209e92d7af1e5f4644dc42deb1e7'),
        '0.34.7': ('36', '2c6b167f161944a21bed1c443b5ea88e68852acaee8d0d3deae430194d93edde'),
        '0.34.8': ('38', '996c5d04fd3117504bcfca5f9cf006c2157ba5f2108d5b4557b6e25618ae7e93'),
        '0.34.9': ('38', '579000e68162ba9ebb900889b1a3bf9051a155f78c9d3f2a33a9743086a9fa01'),
        '0.34.10': ('38', 'e1fdb18aecc395ddd43c39e086ccf08b7d0bd2e2e4d4ee87e30852b6a68702e2'),
    }[milestone]
    targets = {
        'aarch64-apple-darwin': ('native',),
        'aarch64-unknown-linux-musl': ('native', 'qemu-user'),
        'riscv64gc-unknown-linux-gnu': ('native', 'qemu-user'),
        'x86_64-pc-windows-msvc': ('host-cpu-kvm',),
        'x86_64-unknown-linux-gnu': ('native',),
    }
    suites = {'der_foundation_consumer': consumer, 'asn1': '9', 'direct_asn1': '9',
              'der_reader': '14', 'direct_der_reader': '14'}
    if milestone in ('0.34.7', '0.34.8', '0.34.9', '0.34.10'):
        suites.update(asn1_contents='5', ber_framing='12')
    if milestone in ('0.34.8', '0.34.9', '0.34.10'):
        suites.update(ber_values='11', ber_temporal='9', ber_strings='10', ber_schema='7',
                      ber_associated='4', ber_stream='6', ber_tags='2')
    if milestone in ('0.34.9', '0.34.10'):
        suites.update(ber_schema='11', ber_write_framing='4', ber_write_values='11',
                      ber_write_schema='7', ber_write_stream='6', ber_write_secret='5')
    if milestone == '0.34.10':
        suites.update(ber_write_secret='8', accept_direct='13', accept_direct_secret='15',
                      accept_facade='14', accept_facade_secret='16')
    expected = {(target, mode, version, name)
                for target, modes in targets.items() for mode in modes
                for version in ('1.90.0', '1.100.1') for name in suites}
    lines = data.decode('ascii').splitlines()
    if not lines or lines[0] != 'target\texecution\trust\tsuite\tpassed\texecutable_sha256':
        raise ValueError('wrong DER platform header')
    binaries = {}
    for line in lines[1:]:
        target, mode, version, name, count, digest = line.split('\t')
        row = (target, mode, version, name)
        if row not in expected or count != suites[name] or not re.fullmatch('[a-f0-9]{64}', digest):
            raise ValueError('unexpected, duplicate or incomplete DER platform result')
        expected.remove(row)
        if binaries.setdefault((target, version, name), digest) != digest:
            raise ValueError('different native and emulated DER executables')
    if expected:
        raise ValueError('missing DER platform result')
    if hashlib.sha256(data).hexdigest() != pin:
        raise ValueError(f'frozen v{milestone} DER platform record changed')
    return len(binaries)


def campaign_evidence(root):
    """Require executed campaigns, not a manually asserted PASS report."""
    runner = runpy.run_path(str(root / 'scripts/assurance/codec_fuzz.py'))
    source = runner['source']()
    print(f'DER campaign source SHA-256: {source}')
    # Keep the evidence helper independently testable with its small historical
    # runner fixture, while the live manager also exposes BER and CER groups.
    targets = tuple(target for target in runner['TARGETS'] if target.startswith('der_'))
    if targets != ('der_frames', 'der_values', 'der_schema'):
        raise ValueError('DER campaign inventory changed')
    for target in targets:
        try:
            runner['verify'](target, source)
        except (OSError, KeyError, ValueError) as error:
            raise ValueError(f'missing or stale one-hour DER campaign: {target}') from error


def load(root, *, strict=False, full=False, verbose=False):
    folder = root / 'assurance/der-foundation'
    records = tomllib.loads((folder / f'v{VERSION}.toml').read_text())
    inventory = (folder / 'consumer/src/universal-tags.md').read_text()
    release = tomllib.loads((root / 'release-crates.toml').read_text())['release']
    version = tuple(map(int, release['version'].split('-', 1)[0].split('.')))
    names = validate(records, inventory, strict=strict or version >= (0, 34, 3), full=full)
    if version >= (0, 34, 6):
        readme = (root / 'crates/brynja-encoding-der/README.md').read_text().splitlines()
        profile = ('| Japanese JAPAN/MARC controls | ✅ | By agreement only: six IR 74 CEX commands, '
                   '`1C 4E` through `1C 53`, with JIS X 0208:1990 active. |')
        complete = ('| Full Japanese JIS C 6225:1979 CEX command and operand table | ✅ | '
                    'By agreement only: `with_jis_c6225_cex()` validates all 52 assigned commands. '
                    'The default profile rejects all CEX commands. |')
        if readme.count(profile) != 1 or readme.count(complete) != 1:
            raise ValueError('DER profile acceptance requires the documented CEX agreements')
    total = platform_report((folder / f'v{VERSION}-platforms.tsv').read_bytes())
    todo = records['remaining']
    print(f'DER v{VERSION} inventory: {len(TAGS)} tags, {len(names)} required witnesses, '
          f'{len(todo)} open for v{VERSION}.')
    print(f'  Frozen pre-review matrix (305111ac): {total} executables, not a new execution.')
    if version >= (0, 34, 4):
        for label in ('0.34.4', '0.34.4-schema-update', '0.34.4-open-pair'):
            count = platform_report((folder / f'v{label}-platforms.tsv').read_bytes(), label)
            print(f'  Frozen v{label} matrix: {count} executables, not a new execution.')
    if version >= (0, 34, 5):
        count = platform_report((folder / 'v0.34.5-platforms.tsv').read_bytes(), '0.34.5')
        print(f'  Frozen v0.34.5 secret-output matrix: {count} executables, not a new execution.')
    if version >= (0, 34, 6):
        count = platform_report((folder / 'v0.34.6-platforms.tsv').read_bytes(), '0.34.6')
        print(f'  Frozen v0.34.6 pre-review matrix (85742926): {count} executables, not a new execution.')
        count = platform_report((folder / 'v0.34.6-conformance-platforms.tsv').read_bytes(), '0.34.6-conformance')
        print(f'  Frozen v0.34.6 conformance matrix (28205186): {count} executables, not a new execution.')
    if version >= (0, 34, 7):
        count = platform_report((folder / 'v0.34.7-platforms.tsv').read_bytes(), '0.34.7')
        print(f'  Frozen v0.34.7 ASN.1/BER/DER matrix: {count} executables, not a new execution.')
    if version >= (0, 34, 8):
        count = platform_report((folder / 'v0.34.8-platforms.tsv').read_bytes(), '0.34.8')
        print(f'  Frozen v0.34.8 typed BER matrix: {count} executables, not a new execution.')
    if version >= (0, 34, 9):
        count = platform_report((folder / 'v0.34.9-platforms.tsv').read_bytes(), '0.34.9')
        print(f'  Frozen v0.34.9 BER writer matrix: {count} executables, not a new execution.')
    if version >= (0, 34, 10):
        count = platform_report((folder / 'v0.34.10-platforms.tsv').read_bytes(), '0.34.10')
        print(f'  Frozen v0.34.10 BER acceptance matrix: {count} executables, not a new execution.')
    print('  B1b: JIS C 6225:1979 (52 assigned commands) and JAPAN/MARC (six), both opt-in.')
    if verbose:
        for key, item in todo.items():
            print(f'  {key}: {item}')
    return names


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--require-complete', action='store_true')
    parser.add_argument('--require-evidence', action='store_true',
                        help='require source-bound one-hour DER campaigns before signing')
    parser.add_argument('--require-full-repertoire', action='store_true',
                        help='require the complete inventory including both IR 74 CEX agreements')
    args = parser.parse_args()
    try:
        load(ROOT, strict=args.require_complete, full=args.require_full_repertoire, verbose=True)
        if args.require_evidence:
            campaign_evidence(ROOT)
    except ValueError as error:
        parser.error(str(error))
