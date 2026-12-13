"""Transfer and call-site checks for the RV64 linked review suite."""

import hashlib
import json
from unittest.mock import patch

from aes_riscv_linked_fixtures import m, public_fixture, runner, secret_fixture


class TransferCases:
    def test_wrong_crate_cannot_stand_in_for_extracted_key_owners(self):
        for inspect, fixture in ((runner.public, public_fixture), (runner.secret, secret_fixture)):
            nm, _ = fixture('1.90.0', 'abort')
            old = nm.replace('17brynja_cipher_aes3aes9execution', '13brynja_crypto3aes9execution')
            self.assertNotEqual(nm, old)
            with self.assertRaises(ValueError):
                inspect.select(old)

    def test_output_boundary_report_contains_only_static_code_metadata(self):
        for compiler in ('1.90.0', '1.99.1'):
            for panic in ('abort', 'unwind'):
                nm, image = secret_fixture(compiler, panic)
                report = runner.secret.inspect(nm, image, compiler, panic)
                self.assertEqual(set(report), {'secret', 'imports', 'scope'})
                self.assertEqual(json.loads(json.dumps(report)), report)
                self.assertIsInstance(report['scope'], str)
                rows = runner.secret.select(nm)
                for row in report['secret']:
                    self.assertEqual(set(row), {'kind', 'bits', 'symbol', 'address',
                                                'size', 'targets', 'body_sha256'})
                    symbol, address, size = rows[row['kind'], row['bits']]
                    self.assertEqual((row['symbol'], row['address'], row['size']),
                                     (symbol, address, size))
                    pos = m.mapped(image, address, size)
                    self.assertEqual(row['body_sha256'],
                                     hashlib.sha256(image[pos:pos + size]).hexdigest())
                    policy = runner.secret.policy(compiler, panic, row['kind'], row['bits'])
                    self.assertEqual(set(row['targets']), {c['role'] for c in policy['calls']})
                    for address in row['targets'].values():
                        self.assertIsInstance(address, int)
                        m.mapped(image, address, 1)
                for name, row in report['imports'].items():
                    self.assertEqual(set(row), {'name', 'address', 'slot', 'size', 'scope'})
                    self.assertIsInstance(row['scope'], str)
                    self.assertEqual(row['name'], name)
                    self.assertEqual(row['size'], 16)
                    self.assertIsInstance(row['address'], int)
                    self.assertIsInstance(row['slot'], int)

    def test_secret_all_profiles_widths_owners_and_manglings(self):
        c = runner.secret
        self.assertEqual(len(c.POLICY['bodies']), 24)
        for compiler in ('1.90.0', '1.99.1'):
            for panic in ('abort', 'unwind'):
                nm, image = secret_fixture(compiler, panic)
                report = c.inspect(nm, image, compiler, panic)
                self.assertEqual({(r['kind'], r['bits']) for r in report['secret']},
                                 {(k, b) for k in ('cached', 'ephemeral') for b in (128, 192, 256)})
                imports = {'memcpy', 'memset'} | ({'_Unwind_Resume'} if (compiler, panic) == ('1.90.0', 'unwind') else set())
                self.assertEqual(set(report['imports']), imports)
                current = nm
                for bits in (128, 192, 256):
                    for name in (f'9Aes{bits}Key', f'17Aes{bits}ExpandedKey'):
                        current = current.replace(f'_ZN17brynja_cipher_aes3aes9execution{name}6secret17h0123456789abcdefE',
                                                  f'_RNvMsa_NtNtCstest_17brynja_cipher_aes3aes9executionNtB5_{name}6secret')
                self.assertEqual(len(c.inspect(current, image, compiler, panic)['secret']), 6)

    def test_secret_every_body_bit_including_destination_result_and_direction(self):
        c = runner.secret
        for compiler in ('1.90.0', '1.99.1'):
            for panic in ('abort', 'unwind'):
                nm, image = secret_fixture(compiler, panic)
                for r in c.inspect(nm, image, compiler, panic)['secret']:
                    pos = m.mapped(image, r['address'], r['size'])
                    for offset in range(pos, pos+r['size']):
                        for bit in range(8):
                            changed = bytearray(image)
                            changed[offset] ^= 1 << bit
                            with self.assertRaisesRegex(ValueError, 'template mismatch'):
                                c.check_body(bytes(changed), r['address'], r['size'], compiler,
                                             panic, r['kind'], r['bits'], r['targets'])

    def test_secret_wrong_width_direction_copy_fill_and_clear_edges(self):
        c = runner.secret
        nm, image = secret_fixture('1.99.1', 'abort')
        leaves = {(kind, bits): a for _, a, _, kind, bits in m.select(nm)}
        permits = runner.sessions.select(nm)
        for kind in ('cached', 'ephemeral'):
            cases = [('clear', 0x5002), ('clear', 0x5100), ('memcpy', 0x6e20)]
            if kind == 'cached':
                cases += [('transform', leaves['transform', 192]), ('transform', leaves['expand', 128])]
            else:
                cases += [('expand', leaves['expand', 256]), ('memset', 0x6e10),
                          ('encrypt', permits['decrypt', 128][1]), ('decrypt', permits['encrypt', 128][1]),
                          ('encrypt', permits['encrypt', 256][1]), ('decrypt', leaves['transform', 128])]
            _, address, size = c.select(nm)[kind, 128]
            for role, target in cases:
                for edge in (e for e in c.policy('1.99.1', 'abort', kind, 128)['calls'] if e['role'] == role):
                    changed = bytearray(image)
                    pos = m.mapped(image, address, size) + edge['offset']
                    encoder = runner.cleanup.tail if edge['tail'] else runner.sessions.call
                    changed[pos:pos+8] = encoder(address+edge['offset'], target)
                    with self.assertRaises(ValueError):
                        c.inspect(nm, bytes(changed), '1.99.1', 'abort')

    def test_secret_unwind_and_tail_edges_bound(self):
        c = runner.secret
        nm, image = secret_fixture('1.90.0', 'unwind')
        count = 0
        for (kind, bits), (_, address, size) in c.select(nm).items():
            for edge in (e for e in c.policy('1.90.0', 'unwind', kind, bits)['calls'] if e['role'] == '_Unwind_Resume'):
                changed = bytearray(image)
                pos = m.mapped(image, address, size) + edge['offset']
                changed[pos:pos+8] = runner.sessions.call(address+edge['offset'], 0x6e10)
                with self.assertRaises(ValueError):
                    c.inspect(nm, bytes(changed), '1.90.0', 'unwind')
                count += 1
        self.assertEqual(count, 9)
        for compiler, panic in (('1.90.0', 'abort'), ('1.99.1', 'abort'), ('1.99.1', 'unwind')):
            nm, image = secret_fixture(compiler, panic)
            for bits in (128, 192, 256):
                _, address, size = c.select(nm)['cached', bits]
                edge = next(e for e in c.policy(compiler, panic, 'cached', bits)['calls'] if e['tail'])
                changed = bytearray(image)
                pos = m.mapped(image, address, size) + edge['offset']
                changed[pos:pos+8] = runner.sessions.call(address+edge['offset'], 0x5000)
                with self.assertRaisesRegex(ValueError, 'template mismatch'):
                    c.inspect(nm, bytes(changed), compiler, panic)

    def test_secret_corrupt_leaf_session_cleanup_and_import_rejected(self):
        c = runner.secret
        nm, image = secret_fixture('1.90.0', 'unwind')
        targets = [a for _, a, _, _, _ in m.select(nm)]
        targets += [a for _, a, _ in runner.sessions.select(nm).values()]
        targets += [0x5000, 0x5100, 0x5200, 0x6e00, 0x6e10, 0x6e20]
        for address in targets:
            changed = bytearray(image)
            pos = m.mapped(image, address, 4)
            changed[pos:pos+4] = bytes.fromhex('73000000')
            with self.assertRaises(ValueError):
                c.inspect(nm, bytes(changed), '1.90.0', 'unwind')
        for name in (b'memcpy\0', b'memset\0', b'_Unwind_Resume\0'):
            changed = bytearray(image)
            changed[image.index(name, 0x5c00)] = ord('z')
            with self.assertRaises(ValueError):
                c.inspect(nm, bytes(changed), '1.90.0', 'unwind')

    def test_secret_symbols_and_extents_fail_closed(self):
        c = runner.secret
        nm, image = secret_fixture('1.99.1', 'abort')
        for bad in ('\n'.join(nm.splitlines()[:-1]), nm+'\n'+nm.splitlines()[-1],
                    nm.replace('9Aes256Key6secret', '9Aes512Key6secret'),
                    nm.replace(' t _ZN17brynja_cipher_aes3aes9execution', ' D _ZN17brynja_cipher_aes3aes9execution'),
                    nm.replace('3000 208', '3001 208'), nm.replace('3000 208', '3000 0'),
                    nm.replace('3000 208', '3000 20a'), nm.replace('3300 208', '3000 208')):
            self.assertNotEqual(bad, nm)
            with self.assertRaises(ValueError):
                c.inspect(bad, image, '1.99.1', 'abort')

    def test_secret_policy_offsets_population_tail_and_targets_fail_closed(self):
        c = runner.secret
        for args in (('nightly', 'abort', 'cached', 128), ('1.99.1', 'other', 'cached', 128),
                     ('1.99.1', 'abort', 'other', 128), ('1.99.1', 'abort', 'cached', 512)):
            with self.assertRaises(ValueError):
                c.policy(*args)
        for targets in ({'clear': 0x5000}, {'clear': 0x5000, 'memcpy': 0x6e10, 'transform': 0x1100, 'extra': 0x6000}):
            with self.assertRaises(ValueError):
                c.template('1.99.1', 'abort', 'cached', 128, 0x3000, targets)
        key = '1.99.1/abort/cached/128'
        original = c.POLICY['bodies'][key]
        variants = []
        for field, value in (('offset', 1), ('offset', -2), ('offset', 1000), ('role', 'memset'), ('tail', True)):
            variant = json.loads(json.dumps(original))
            variant['calls'][0][field] = value
            variants.append(variant)
        variant = json.loads(json.dumps(original))
        next(e for e in variant['calls'] if e['tail'])['tail'] = False
        variants.append(variant)
        variant = json.loads(json.dumps(original))
        variant['calls'][1]['offset'] = variant['calls'][0]['offset']+2
        variants.append(variant)
        variant = json.loads(json.dumps(original))
        variant['calls'].append(dict(variant['calls'][0]))
        variants.append(variant)
        variant = json.loads(json.dumps(original))
        raw = bytearray.fromhex(variant['bytes'])
        raw[variant['calls'][0]['offset']] = 1
        variant['bytes'] = raw.hex()
        variants.append(variant)
        for variant in variants:
            with patch.dict(c.POLICY['bodies'], {key: variant}), self.assertRaises(ValueError):
                c.policy('1.99.1', 'abort', 'cached', 128)

    def test_public_complete_population_all_profiles_and_manglings(self):
        c = runner.public
        self.assertEqual(len(c.POLICY['bodies']), 24)
        for compiler in ('1.90.0', '1.99.1'):
            for panic in ('abort', 'unwind'):
                nm, image = public_fixture(compiler, panic)
                report = c.inspect(nm, image, compiler, panic)
                self.assertEqual({(r['kind'], r['bits']) for r in report['public']},
                                 {(k, b) for k in ('cached', 'ephemeral') for b in (128, 192, 256)})
                imports = {'memcpy', 'memset'} | ({'_Unwind_Resume'} if (compiler, panic) == ('1.90.0', 'unwind') else set())
                self.assertEqual(set(report['imports']), imports)
                current = nm
                for bits in (128, 192, 256):
                    current = current.replace(f'_ZN30brynja_aes_accelerated_fixture9public{bits}17h0123456789abcdefE',
                                              f'_RNvCstest_30brynja_aes_accelerated_fixture9public{bits}')
                    current = current.replace(f'_ZN17brynja_cipher_aes3aes9execution17Aes{bits}ExpandedKey20encrypt_block_public17h0123456789abcdefE',
                                              f'_RNvMsa_NtNtCstest_17brynja_cipher_aes3aes9executionNtB5_17Aes{bits}ExpandedKey20encrypt_block_public')
                self.assertEqual(len(c.inspect(current, image, compiler, panic)['public']), 6)

    def test_public_every_body_bit_including_guards_counts_and_calls_is_bound(self):
        c = runner.public
        for compiler in ('1.90.0', '1.99.1'):
            for panic in ('abort', 'unwind'):
                nm, image = public_fixture(compiler, panic)
                for r in c.inspect(nm, image, compiler, panic)['public']:
                    pos = m.mapped(image, r['address'], r['size'])
                    for offset in range(pos, pos+r['size']):
                        for bit in range(8):
                            changed = bytearray(image)
                            changed[offset] ^= 1 << bit
                            with self.assertRaisesRegex(ValueError, 'template mismatch'):
                                c.check_body(bytes(changed), r['address'], r['size'], compiler,
                                             panic, r['kind'], r['bits'], r['targets'])

    def test_public_wrong_width_copy_fill_and_clear_targets(self):
        c = runner.public
        nm, image = public_fixture('1.99.1', 'abort')
        leaves = {(kind, bits): a for _, a, _, kind, bits in m.select(nm)}
        for kind in ('cached', 'ephemeral'):
            cases = [('transform', leaves['transform', 192]), ('transform', leaves['expand', 128]),
                     ('clear', 0x5002), ('clear', 0x5100), ('memcpy', 0x6e20)]
            if kind == 'ephemeral':
                cases += [('expand', leaves['expand', 256]), ('memset', 0x6e10)]
            _, address, size = c.select(nm)[kind, 128]
            for role, target in cases:
                for edge in (e for e in c.policy('1.99.1', 'abort', kind, 128)['calls'] if e['role'] == role):
                    changed = bytearray(image)
                    pos = m.mapped(image, address, size) + edge['offset']
                    changed[pos:pos+8] = runner.sessions.call(address+edge['offset'], target)
                    with self.assertRaises(ValueError):
                        c.inspect(nm, bytes(changed), '1.99.1', 'abort')

    def test_public_all_unwind_edges_bound(self):
        c = runner.public
        nm, image = public_fixture('1.90.0', 'unwind')
        count = 0
        for (kind, bits), (_, address, size) in c.select(nm).items():
            for edge in (e for e in c.policy('1.90.0', 'unwind', kind, bits)['calls'] if e['role'] == '_Unwind_Resume'):
                changed = bytearray(image)
                pos = m.mapped(image, address, size) + edge['offset']
                changed[pos:pos+8] = runner.sessions.call(address+edge['offset'], 0x6e10)
                with self.assertRaises(ValueError):
                    c.inspect(nm, bytes(changed), '1.90.0', 'unwind')
                count += 1
        self.assertEqual(count, 12)

    def test_public_corrupt_dependencies_rejected(self):
        c = runner.public
        nm, image = public_fixture('1.90.0', 'unwind')
        targets = [a for _, a, _, _, _ in m.select(nm)] + [0x5000, 0x5100, 0x5200, 0x6e00, 0x6e10, 0x6e20]
        for address in targets:
            changed = bytearray(image)
            pos = m.mapped(image, address, 4)
            changed[pos:pos+4] = bytes.fromhex('73000000')
            with self.assertRaises(ValueError):
                c.inspect(nm, bytes(changed), '1.90.0', 'unwind')
        # Keep code unchanged, but corrupt the dynamic symbol name for memcpy.
        changed = bytearray(image)
        changed[image.index(b'memcpy\0', 0x5c00)] = ord('z')
        with self.assertRaisesRegex(ValueError, 'import'):
            c.inspect(nm, bytes(changed), '1.90.0', 'unwind')

    def test_public_symbol_and_extent_rejections(self):
        c = runner.public
        nm, image = public_fixture('1.99.1', 'abort')
        for bad in ('\n'.join(nm.splitlines()[:-1]), nm+'\n'+nm.splitlines()[-1],
                    nm.replace('9public256', '9public512'), nm.replace(' t _ZN30brynja_aes_accelerated_fixture9public', ' D _ZN30brynja_aes_accelerated_fixture9public'),
                    nm.replace('3000 1b0', '3001 1b0'), nm.replace('3000 1b0', '3000 0'),
                    nm.replace('3000 1b0', '3000 1b2'), nm.replace('3300 1b0', '3000 1b0')):
            self.assertNotEqual(bad, nm)
            with self.assertRaises(ValueError):
                c.inspect(bad, image, '1.99.1', 'abort')

    def test_public_policy_offsets_population_and_targets_fail_closed(self):
        c = runner.public
        for args in (('nightly', 'abort', 'cached', 128), ('1.99.1', 'other', 'cached', 128),
                     ('1.99.1', 'abort', 'other', 128), ('1.99.1', 'abort', 'cached', 512)):
            with self.assertRaises(ValueError):
                c.policy(*args)
        for targets in ({'clear': 0x5000}, {'clear': 0x5000, 'memcpy': 0x6e10, 'transform': 0x1100, 'extra': 0x6000}):
            with self.assertRaises(ValueError):
                c.template('1.99.1', 'abort', 'cached', 128, 0x3000, targets)
        key = '1.99.1/abort/cached/128'
        original = c.POLICY['bodies'][key]
        variants = []
        for field, value in (('offset', 1), ('offset', -2), ('offset', 1000), ('role', 'memset')):
            variant = json.loads(json.dumps(original))
            variant['calls'][0][field] = value
            variants.append(variant)
        variant = json.loads(json.dumps(original))
        variant['calls'][1]['offset'] = variant['calls'][0]['offset']+2
        variants.append(variant)
        variant = json.loads(json.dumps(original))
        variant['calls'].append(dict(variant['calls'][0]))
        variants.append(variant)
        variant = json.loads(json.dumps(original))
        raw = bytearray.fromhex(variant['bytes'])
        raw[variant['calls'][0]['offset']] = 1
        variant['bytes'] = raw.hex()
        variants.append(variant)
        for variant in variants:
            with patch.dict(c.POLICY['bodies'], {key: variant}), self.assertRaises(ValueError):
                c.policy('1.99.1', 'abort', 'cached', 128)
