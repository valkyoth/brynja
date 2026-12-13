"""Startup and session cases for the RV64 linked review suite."""

import json
import struct
import tomllib
from unittest.mock import patch

from aes_riscv_linked_fixtures import (
    constructor_fixture, m, runner, session_fixture, startup, startup_fixture, startup_runner,
)


class StartupCases:
    def test_startup_all_profiles_and_manglings(self):
        for compiler in ('1.90.0', '1.99.1'):
            for panic in ('abort', 'unwind'):
                nm, image = startup_fixture(compiler, panic)
                report = startup.inspect(nm, image, compiler, panic)
                self.assertEqual(len(report['references']), 11)
                self.assertEqual(set(report['imports']), {'bcmp', 'memset'})
                current = nm.replace('_ZN30brynja_aes_accelerated_fixture7startup17h0123456789abcdefE',
                                     '_RNvCstest_30brynja_aes_accelerated_fixture7startup')
                self.assertEqual(startup.select(current)[1:], startup.select(nm)[1:])

    def test_startup_every_code_byte_and_reference_byte_is_bound(self):
        for compiler in ('1.90.0', '1.99.1'):
            nm, image = startup_fixture(compiler, 'abort')
            report = startup.inspect(nm, image, compiler, 'abort')
            # Cache the independently checked, unchanged leaf bodies while
            # mutating only startup code/public data (not kernel bytes).
            with patch.object(startup.machine, 'inspect', return_value=report['dependencies']):
                for pos in range(0x2000, 0x2000+report['size']):
                    with self.subTest(compiler=compiler, byte=pos):
                        changed = image[:pos]+bytes([image[pos]^1])+image[pos+1:]
                        with self.assertRaises(ValueError):
                            startup.inspect(nm, changed, compiler, 'abort')
                cases = list(startup.corruption_cases(image, report['references']))
                self.assertEqual(len(cases), 688)
                self.assertEqual(len({label for label, _ in cases}), 688)
                for label, changed in cases:
                    with self.subTest(compiler=compiler, reference=label):
                        self.assertEqual(sum(a != b for a, b in zip(image, changed)), 1)
                        with self.assertRaisesRegex(ValueError, 'reference mismatch'):
                            startup.inspect(nm, changed, compiler, 'abort')

    def test_startup_wrong_width_direction_import_and_constant_roles(self):
        nm, image = startup_fixture('1.99.1', 'abort')
        report = startup.inspect(nm, image, '1.99.1', 'abort')
        p = startup.policy('1.99.1', 'abort')
        for c in p['calls']:
            target = 0x6e10 if c['role'] == 'memset' else 0x6e20
            if c['role'].startswith(('expand', 'transform')):
                kind = 'expand' if c['role'].startswith('expand') else 'transform'
                target = next(a for _, a, _, k, b in m.select(nm)
                              if k == kind and str(b) not in c['role'])
            pos = 0x2000+c['offset']
            changed = image[:pos]+runner.sessions.call(0x3000+c['offset'], target)+image[pos+8:]
            with self.assertRaises(ValueError):
                startup.inspect(nm, changed, '1.99.1', 'abort')
        for c in (c for c in p['calls'] if c['role'].startswith('transform')):
            # Reviewed caller sequence sets a2=0 immediately before encryption;
            # decryption sets a2=1 before the last schedule-pointer move.
            pos = 0x2000+c['offset']-2
            if image[pos:pos+2] != bytes.fromhex('0146'):
                pos -= 2
                self.assertEqual(image[pos:pos+2], bytes.fromhex('0546'))
            changed = image[:pos]+bytes([image[pos]^4])+image[pos+1:]
            with self.assertRaisesRegex(ValueError, 'template mismatch'):
                startup.inspect(nm, changed, '1.99.1', 'abort')
        r = p['references'][0]
        raw = bytearray.fromhex(p['bytes'])
        startup.materialize(raw, r['high'], r['low'], 0x3000+r['high'], report['references'][1]['address'])
        changed = bytearray(image)
        for off in (r['high'], r['low']):
            changed[0x2000+off:0x2004+off] = raw[off:off+4]
        with self.assertRaisesRegex(ValueError, 'reference mismatch'):
            startup.inspect(nm, bytes(changed), '1.99.1', 'abort')

    def test_startup_does_not_trust_corrupt_kernels_or_import_names(self):
        nm, image = startup_fixture('1.99.1', 'abort')
        for _, address, _, _, _ in m.select(nm):
            pos = m.mapped(image, address, 2)
            changed = image[:pos]+b'\0\0'+image[pos+2:]
            with self.assertRaises(ValueError):
                startup.inspect(nm, changed, '1.99.1', 'abort')
        changed = image.replace(b'bcmp\0', b'fake\0')
        with self.assertRaises(ValueError):
            startup.inspect(nm, changed, '1.99.1', 'abort')

    def test_startup_symbols_policy_mappings_and_corruption_fail_closed(self):
        nm, image = startup_fixture('1.99.1', 'abort')
        row = nm.splitlines()[-1]
        for changed in (nm+'\n'+row, nm.replace(row, ''), nm.replace('7startup17h', '7startup_extra17h')):
            with self.assertRaises(ValueError):
                startup.select(changed)
        with self.assertRaises(ValueError):
            startup.policy('future', 'abort')
        with self.assertRaises(ValueError):
            startup.policy('1.99.1', 'future')
        changed = bytearray(image)
        struct.pack_into('<I', changed, 236, 6)  # public references must be read-only
        with self.assertRaises(ValueError):
            startup.inspect(nm, bytes(changed), '1.99.1', 'abort')
        refs = startup.inspect(nm, image, '1.99.1', 'abort')['references']
        for changed in (refs[:-1], refs+[refs[0]], [dict(r, offset=-1) for r in refs]):
            with self.assertRaises(ValueError):
                list(startup.corruption_cases(image, changed))

    def test_startup_runner_exact_success_and_quarantine_markers(self):
        startup_runner.output_check('AES_RISCV_STARTUP_PASS\n')
        startup_runner.output_check('AES_RISCV_STARTUP_QUARANTINED\n', True)
        for corrupt in (True, False):
            for output in ('', 'AES_RISCV_STARTUP_PASS\nAES_RISCV_STARTUP_PASS\n',
                           'AES_RISCV_STARTUP_UNAVAILABLE\n', 'extra\nAES_RISCV_STARTUP_PASS\n'):
                with self.assertRaises(ValueError):
                    startup_runner.output_check(output, corrupt)
        with self.assertRaises(ValueError):
            startup_runner.output_check('AES_RISCV_STARTUP_PASS\n', True)
        with self.assertRaises(ValueError):
            startup_runner.output_check('AES_RISCV_STARTUP_QUARANTINED\n')

    def test_startup_registry_requires_every_consumer_and_tracks_review_inputs(self):
        registry = tomllib.loads((runner.packaged.ROOT / 'verification/checks.toml').read_text())
        checks = [c for c in registry['checks'] if c.get('category') == 'aes-riscv-startup']
        self.assertEqual(len(checks), 2)
        self.assertEqual({c['command'][-1] for c in checks}, {'1.90.0', '1.99.1'})
        for c in checks:
            compiler = c['command'][-1]
            expected = [f'AES_RISCV_STARTUP_LINKED_PASS: {compiler}; four evidence-only QEMU consumers']
            expected += [f'AES_RISCV_STARTUP_CONSUMER_PASS: {compiler} {r}-{p}; 688 corrupted-answer executions quarantined'
                         for r in ('direct', 'facade') for p in ('abort', 'unwind')]
            self.assertEqual(c['success']['unique_lines'], expected)
            self.assertIn('aes-riscv-linked', c['inputs'])
        paths = registry['groups']['aes-riscv-linked']['paths']
        for name in ('check-aes-riscv-startup.py', 'aes_riscv_startup.py', 'riscv-startup-review.json',
                     'startup-arm-reference.json', 'aes_riscv_sessions.py'):
            self.assertIn('scripts/aes/'+name, paths)
        self.assertIn('assurance/aes-accelerated-campaigns/startup-riscv.rs', paths)

    def test_constructors_complete_population_all_profiles_and_manglings(self):
        c = runner.constructors
        self.assertEqual(len(c.POLICY['bodies']), 15)
        for compiler in ('1.90.0', '1.99.1'):
            for panic in ('abort', 'unwind'):
                nm, image = constructor_fixture(compiler, panic)
                report = c.inspect(nm, image, compiler, panic)
                self.assertEqual({(r['kind'], r['bits']) for r in report['constructors']},
                                 {(k, b) for k in ('key', 'cached') for b in (128, 192, 256)})
                imports = {'memcpy', 'memset'} | ({'resume'} if (compiler, panic) == ('1.90.0', 'unwind') else set())
                self.assertEqual(set(report['imports']), imports)
                current = nm.replace('_ZN30brynja_aes_accelerated_fixture9lifecycle6aes',
                                     '_RNvNtNtCstest_30brynja_aes_accelerated_fixture9lifecycle6aes')
                current = current.replace('17h0123456789abcdefE', '')
                self.assertEqual(len(c.select(current)), 6)

    def test_constructor_every_bit_and_call_relocation_is_bound(self):
        c = runner.constructors
        for compiler in ('1.90.0', '1.99.1'):
            for panic in ('abort', 'unwind'):
                nm, image = constructor_fixture(compiler, panic)
                report = c.inspect(nm, image, compiler, panic)
                for r in report['constructors']:
                    pos = m.mapped(image, r['address'], r['size'])
                    for offset in range(pos, pos + r['size']):
                        for bit in range(8):
                            changed = bytearray(image)
                            changed[offset] ^= 1 << bit
                            with self.assertRaisesRegex(ValueError, 'template mismatch'):
                                c.check_body(bytes(changed), r['address'], r['size'], compiler,
                                             panic, r['kind'], r['bits'], r['targets'])

    def test_constructor_wrong_expansion_clear_and_copy_targets(self):
        c = runner.constructors
        nm, image = constructor_fixture('1.99.1', 'abort')
        rows = c.select(nm)
        expansions = {bits: a for _, a, _, kind, bits in m.select(nm) if kind == 'expand'}
        for kind, role, replacement in (('cached', 'expand', expansions[192]),
                ('cached', 'clear', 0x5002), ('key', 'clear', 0x5100),
                ('key', 'memcpy', 0x6e20), ('cached', 'memset', 0x6e10)):
            _, address, size = rows[kind, 128]
            edge = next(e for e in c.policy('1.99.1', 'abort', kind, 128)['calls'] if e['role'] == role)
            pos = m.mapped(image, address, size) + edge['offset']
            changed = bytearray(image)
            encoder = runner.cleanup.tail if edge['tail'] else runner.sessions.call
            changed[pos:pos + 8] = encoder(address + edge['offset'], replacement)
            with self.assertRaises(ValueError):
                c.inspect(nm, bytes(changed), '1.99.1', 'abort')

    def test_constructor_all_repeated_import_calls_are_bound(self):
        c = runner.constructors
        nm, image = constructor_fixture('1.90.0', 'unwind')
        _, address, size = c.select(nm)['cached', 128]
        edges = [e for e in c.policy('1.90.0', 'unwind', 'cached', 128)['calls'] if e['role'] == 'resume']
        self.assertEqual(len(edges), 2)
        for edge in edges:
            changed = bytearray(image)
            pos = m.mapped(image, address, size) + edge['offset']
            changed[pos:pos + 8] = runner.sessions.call(address + edge['offset'], 0x6e10)
            with self.assertRaises(ValueError):
                c.inspect(nm, bytes(changed), '1.90.0', 'unwind')

    def test_constructor_corrupt_helpers_are_not_trusted(self):
        c = runner.constructors
        nm, image = constructor_fixture('1.99.1', 'abort')
        expansion = next(a for _, a, _, kind, bits in m.select(nm) if (kind, bits) == ('expand', 128))
        for address in (expansion, 0x5000, 0x6e10, 0x6e20):
            changed = bytearray(image)
            pos = m.mapped(image, address, 4)
            changed[pos:pos + 4] = bytes.fromhex('73000000')
            with self.assertRaises(ValueError):
                c.inspect(nm, bytes(changed), '1.99.1', 'abort')

    def test_constructor_symbols_extents_and_import_identity(self):
        c = runner.constructors
        nm, image = constructor_fixture('1.99.1', 'abort')
        for bad in ('\n'.join(nm.splitlines()[:-1]), nm + '\n' + nm.splitlines()[-1],
                    nm.replace('6aes25610new_cached', '6aes51210new_cached'),
                    nm.replace('3000 92', '3001 92'), nm.replace('3000 92', '3000 0'),
                    nm.replace('3200 92', '3000 92')):
            with self.assertRaises(ValueError):
                c.inspect(bad, image, '1.99.1', 'abort')
        for address, name in ((0x6e00, 'memcpy'), (0x6e10, 'memset'), (0x6e20, '_Unwind_Resume'), (0x6e10, 'other')):
            with self.assertRaises(ValueError):
                runner.sessions.runtime_import(image, address, name)

    def test_constructor_policy_and_target_population_fail_closed(self):
        c = runner.constructors
        for args in (('nightly', 'abort', 'key', 128), ('1.99.1', 'other', 'key', 128),
                     ('1.99.1', 'abort', 'other', 128), ('1.99.1', 'abort', 'key', 512)):
            with self.assertRaises(ValueError):
                c.policy(*args)
        for targets in ({'clear': 0x5000}, {'clear': 0x5000, 'memcpy': 0x6e10, 'extra': 0x6000}):
            with self.assertRaises(ValueError):
                c.template('1.99.1', 'abort', 'key', 128, 0x3000, targets)
        key = '1.99.1/base/key/128'
        original = c.POLICY['bodies'][key]
        variants = []
        for field, value in (('offset', 1), ('role', 'memset'), ('tail', True)):
            variant = json.loads(json.dumps(original))
            variant['calls'][0][field] = value
            variants.append(variant)
        variant = json.loads(json.dumps(original))
        variant['calls'].append(dict(variant['calls'][0]))
        variants.append(variant)
        for variant in variants:
            with patch.dict(c.POLICY['bodies'], {key: variant}), self.assertRaises(ValueError):
                c.policy('1.99.1', 'abort', 'key', 128)

    def test_sessions_all_widths_directions_compilers_and_panic_profiles(self):
        for compiler in ('1.90.0', '1.99.1'):
            for panic in ('abort', 'unwind'):
                nm, image = session_fixture(compiler, panic)
                report = runner.sessions.inspect(nm, image, compiler, panic)
                self.assertEqual({(r['bits'], r['direction']) for r in report['sessions']},
                                 {(b, d) for b in (128, 192, 256) for d in ('encrypt', 'decrypt')})
                self.assertEqual(report['resume_import'] is not None, (compiler, panic) == ('1.90.0', 'unwind'))
                current = nm.replace('_ZN17brynja_crypto_cpu3aes7Session',
                                     '_RNvMs0_NtCstest_17brynja_crypto_cpu3aesNtB5_7Session')
                current = current.replace('17h0123456789abcdefE', '')
                self.assertEqual(len(runner.sessions.select(current)), 6)

    def test_session_known_call_encodings_and_policy_extents(self):
        s = runner.sessions
        for source, target, raw in ((0x13870, 0x125c4, '97f0ffffe78040d5'),
                                    (0x138fc, 0x47a0, '9710ffffe78040ea'),
                                    (0x10b14, 0x10b82, '97000000e780e006')):
            self.assertEqual(s.call(source, target).hex(), raw)
            self.assertEqual(s.call_target(bytes.fromhex(raw), source), target)
        for compiler in ('1.90.0', '1.99.1'):
            for panic in ('abort', 'unwind'):
                for direction in ('encrypt', 'decrypt'):
                    landing = (compiler, panic) == ('1.90.0', 'unwind')
                    raw = s.template(compiler, panic, direction, 0x3000, 0x1800, 0x3e00 if landing else None)
                    self.assertEqual(len(raw), 194 if landing else
                                     (150 if compiler == '1.90.0' else 156) + (2 if direction == 'decrypt' else 0))
        for args in ((1, 2), (2, 3), (0, 1 << 32), (-2, 4)):
            with self.assertRaises(ValueError):
                s.call(*args)
        for raw in (b'', bytes.fromhex('97000000'), bytes.fromhex('1703000067000300')):
            with self.assertRaises(ValueError):
                s.call_target(raw, 0x3000)

    def test_session_every_bit_including_landing_pad_is_bound(self):
        s = runner.sessions
        for compiler in ('1.90.0', '1.99.1'):
            for panic in ('abort', 'unwind'):
                nm, image = session_fixture(compiler, panic)
                kernels = {bits: address for _, address, _, kind, bits in m.select(nm) if kind == 'transform'}
                resume = 0x3e00 if (compiler, panic) == ('1.90.0', 'unwind') else None
                # Widths share exact templates; complete population checked above.
                for (direction, bits), (_, address, size) in s.select(nm).items():
                    if bits != 128:
                        continue
                    pos = m.mapped(image, address, size)
                    for offset in range(pos, pos + size):
                        for bit in range(8):
                            changed = bytearray(image)
                            changed[offset] ^= 1 << bit
                            with self.assertRaisesRegex(ValueError, 'template mismatch'):
                                s.check_body(bytes(changed), address, size, compiler, panic,
                                             direction, kernels[bits], resume)

    def test_session_kernel_width_and_actual_leaf_validation(self):
        s = runner.sessions
        nm, image = session_fixture('1.99.1', 'abort')
        kernels = {bits: (address, size) for _, address, size, kind, bits in m.select(nm) if kind == 'transform'}
        changed = bytearray(image)
        changed[0x202e:0x2036] = s.call(0x302e, kernels[192][0])
        with self.assertRaisesRegex(ValueError, 'template mismatch'):
            s.inspect(nm, bytes(changed), '1.99.1', 'abort')
        changed = bytearray(image)
        address, size = kernels[128]
        pos = m.mapped(image, address, size)
        changed[pos:pos + 4] = bytes.fromhex('73000000')
        with self.assertRaisesRegex(ValueError, 'unmodeled instruction'):
            s.inspect(nm, bytes(changed), '1.99.1', 'abort')

    def test_session_symbol_population_overlap_and_unknown_profiles(self):
        s = runner.sessions
        nm, image = session_fixture('1.99.1', 'abort')
        for bad in ('\n'.join(nm.splitlines()[:-1]), nm + '\n' + nm.splitlines()[-1],
                    nm.replace('encrypt128', 'encrypt512'), nm.replace('3000 9c', '3001 9c'),
                    nm.replace('3000 9c', '3000 0'), nm.replace('3100 9c', '3000 9c')):
            with self.assertRaises(ValueError):
                s.inspect(bad, image, '1.99.1', 'abort')
        for compiler, panic, direction, resume in (('nightly', 'abort', 'encrypt', None),
                ('1.99.1', 'other', 'encrypt', None), ('1.99.1', 'abort', 'expand', None),
                ('1.99.1', 'abort', 'encrypt', 0x3e00), ('1.90.0', 'unwind', 'encrypt', None)):
            with self.assertRaises(ValueError):
                s.template(compiler, panic, direction, 0x3000, 0x1800, resume)
