#!/usr/bin/env python3
"""Actual-byte negative controls for the bounded RV64 leaf review."""
import struct
import tomllib
import unittest
from unittest.mock import patch

from aes_riscv_linked_fixtures import (
    body, cleanup_fixture, first, fixture, m, replace, runner, session_fixture,
)
from aes_riscv_startup_cases import StartupCases
from aes_riscv_transfer_cases import TransferCases


class RiscVLinkedTests(TransferCases, StartupCases, unittest.TestCase):
    def test_resume_stub_every_bit_and_live_dynamic_binding(self):
        s = runner.sessions
        _, image = session_fixture('1.90.0', 'unwind')
        self.assertEqual(s.resume_import(image, 0x3e00)['slot'], 0x5200)
        for offset in range(0x2e00, 0x2e10):
            for bit in range(8):
                changed = bytearray(image)
                changed[offset] ^= 1 << bit
                with self.assertRaises(ValueError):
                    s.resume_import(bytes(changed), 0x3e00)
        # Live PT_DYNAMIC must name these tables. Section-name/text substitutions
        # cannot rescue invalid tags, symbol identity, relocation or memory access.
        mutations = ((0x3000, '<q', 23), (0x3008, '<Q', 25), (0x3028, '<Q', 0x3c30),
                     (0x3048, '<Q', 16), (0x3058, '<Q', 17), (0x3070, '<q', 1),
                     (0x2c88, '<Q', (1 << 32) | 6), (0x2c90, '<q', 1),
                     (0x2c80, '<Q', 0x5208), (0x2c58, '<I', 100),
                     (0x2c5c, '<B', 0x22), (0x2c5d, '<B', 1), (0x2c5e, '<H', 1),
                     (0x2c60, '<Q', 1), (124, '<I', 4), (184, '<Q', 0x3010),
                     (0x2c01, '<B', ord('X')))
        for offset, fmt, value in mutations:
            changed = bytearray(image)
            struct.pack_into(fmt, changed, offset, value)
            with self.assertRaises(ValueError, msg=(offset, value)):
                s.resume_import(bytes(changed), 0x3e00)

    def test_resume_duplicate_imports_slots_and_missing_terminator(self):
        s = runner.sessions
        _, image = session_fixture('1.90.0', 'unwind')
        for target in (0x5200, 0x5208):
            changed = bytearray(image)
            struct.pack_into('<Q', changed, 0x3008, 48)
            struct.pack_into('<QQq', changed, 0x2c98, target, (1 << 32) | 5, 0)
            with self.assertRaises(ValueError):
                s.resume_import(bytes(changed), 0x3e00)
        changed = bytearray(image)
        changed[0x2c00:0x2c10] = b'X' * 16
        with self.assertRaisesRegex(ValueError, 'unterminated import name'):
            s.resume_import(bytes(changed), 0x3e00)

    def test_cleanup_both_endpoints_and_panic_profiles(self):
        for compiler in runner.cleanup.CLEAR:
            for panic in ('abort', 'unwind'):
                nm, image = cleanup_fixture(compiler, panic)
                report = runner.cleanup.inspect(nm, image, compiler, panic)
                self.assertEqual({r['role'] for r in report['bodies']}, {'clear', 'block', 'key'})
                current_nm = nm.replace('_ZN', '_RNvNtCstest_').replace('17h0123456789abcdefE', '')
                self.assertEqual(len(runner.cleanup.inspect(current_nm, image, compiler, panic)['bodies']), 3)

    def test_cleanup_independent_known_relocations(self):
        # Real linked AUIPC/JALR encodings with positive and negative low halves.
        self.assertEqual(runner.cleanup.tail(0xb2e4, 0xf8ce).hex(), '174300006700a35e')
        self.assertEqual(runner.cleanup.tail(0xbf16, 0x10c84).hex(), '175300006700e3d6')
        self.assertEqual(runner.cleanup.tail(0x2000, 0x1800).hex(), '1703000067000380')
        for source, target in ((1, 2), (2, 3), (-2, 2), (0, 1 << 32)):
            with self.assertRaises(ValueError):
                runner.cleanup.tail(source, target)

    def test_cleanup_every_instruction_bit_is_bound(self):
        for compiler in runner.cleanup.CLEAR:
            for panic in ('abort', 'unwind'):
                nm, image = cleanup_fixture(compiler, panic)
                for address, size, _ in runner.cleanup.select(nm).values():
                    start = m.mapped(image, address, size)
                    for offset in range(start, start + size):
                        for bit in range(8):
                            changed = bytearray(image)
                            changed[offset] ^= 1 << bit
                            with self.assertRaisesRegex(ValueError, 'template mismatch'):
                                runner.cleanup.inspect(nm, bytes(changed), compiler, panic)

    def test_cleanup_symbol_population_and_extents(self):
        nm, image = cleanup_fixture('1.99.1', 'abort')
        for bad in ('\n'.join(nm.splitlines()[:2]), nm + '\n' + nm.splitlines()[0],
                    nm.replace('6aes128', '6aes192'), nm.replace(' t ', ' d '),
                    nm.replace('1200 c', '1100 c'), nm.replace('1200 c', '1201 c'),
                    nm.replace('1200 c', '1200 0'), nm.replace('1200 c', '1200 19')):
            with self.assertRaises(ValueError):
                runner.cleanup.inspect(bad, image, '1.99.1', 'abort')

    def test_cleanup_wrong_target_or_profile_is_rejected(self):
        nm, image = cleanup_fixture('1.99.1', 'unwind')
        for compiler, panic in (('1.90.0', 'unwind'), ('1.99.1', 'abort'), ('nightly', 'unwind'), ('1.99.1', 'other')):
            with self.assertRaises(ValueError):
                runner.cleanup.inspect(nm, image, compiler, panic)
        for offset in (4, 14):
            changed = bytearray(image)
            changed[0x200 + offset:0x208 + offset] = runner.cleanup.tail(0x1200 + offset, 0x1102)
            with self.assertRaisesRegex(ValueError, 'template mismatch'):
                runner.cleanup.inspect(nm, bytes(changed), '1.99.1', 'unwind')

    def test_all_widths_directions_and_exact_access_populations(self):
        nm, image = fixture()
        report = m.inspect(nm, image)
        self.assertEqual(len(report['kernels']), 6)
        for row in report['kernels']:
            bits = row['bits']
            for path in row['paths']:
                self.assertEqual(path['writes'], (bits // 32 + 7) * 16 if row['kind'] == 'expand' else 16)
                self.assertEqual(path['reads'], {128: 336, 192: 392, 256: 448}[bits]
                                 if row['kind'] == 'expand' else (bits // 32 + 8) * 16)
                self.assertLess(path['steps'], 20000)

    def test_decoder_known_words_and_compressed_signs(self):
        cases = {0x4281: ('addi', 5, 0, 0), 0x167d: ('addi', 12, 12, -1),
                 0x1f62: ('slli', 30, 30, 56), 0x8eae: ('add', 29, 0, 11),
                 0x8082: ('ret',), 0x31a39393: ('aes64ks1i', 7, 7, 10),
                 0x30029293: ('aes64im', 5, 5), 0x366283b3: ('aes64esm', 7, 5, 6),
                 0x326283b3: ('aes64es', 7, 5, 6), 0x3e6283b3: ('aes64dsm', 7, 5, 6),
                 0x3a6283b3: ('aes64ds', 7, 5, 6), 0x007f81a3: ('sb', 7, 31, 3)}
        for word, expected in cases.items():
            n = 2 if word < 65536 else 4
            self.assertEqual(m.decode(word.to_bytes(n, 'little'))[0], (n, expected))
        # Both compressed backward branches in the fixture land on instructions.
        self.assertEqual([inst[3] for _, inst in m.decode(body()).values()
                          if inst[0] == 'bne'], [0x13e, 0x454])

    def test_legacy_symbols_use_unique_bounded_width_not_sort_order(self):
        nm, image = fixture()
        legacy = []
        for index, line in enumerate(nm.splitlines()):
            prefix = line.split(' t ')[0]
            kind = '6expand' if 'expand' in line else '9transform'
            legacy.append(f'{prefix} t _ZN17brynja_crypto_cpu3aes7riscv64{kind}17h{index:016x}E')
        result = m.inspect('\n'.join(reversed(legacy)), image)
        self.assertEqual({(r['kind'], r['bits']) for r in result['kernels']},
                         {(kind, bits) for kind in ('expand', 'transform') for bits in (128, 192, 256)})
        # Replacing one body with another width must not yield a six-width pass.
        rows = m.select('\n'.join(legacy))
        pos = m.mapped(image, rows[1][1], rows[1][2])
        changed = image[:pos] + body('expand', 128) + image[pos + len(body('expand', 128)):]
        with self.assertRaisesRegex(ValueError, 'width population'):
            m.inspect('\n'.join(legacy), changed)

    def test_unknown_truncated_privileged_call_and_stack_instructions_fail(self):
        for raw in (b'\x13', b'\x13\x00', b'\x00\x00', bytes.fromhex('73000000'),
                    bytes.fromhex('ef000000'), bytes.fromhex('23301100')):
            with self.subTest(raw=raw.hex()), self.assertRaises(ValueError):
                m.decode(raw)

    def test_secret_branch_and_secret_address_mutations_fail(self):
        raw = body()
        at = first(raw, lambda n, ins: ins == ('or', 5, 5, 30))
        # beq t0,zero,+4, after the first secret-byte loads.
        branch = (5 << 15) | (2 << 8) | 0x63
        with self.assertRaisesRegex(ValueError, 'branch uses secret'):
            m.execute(m.decode(replace(raw, at, branch, 4)), 'transform', 128, 1)
        at = first(raw, lambda n, ins: ins == ('lbu', 30, 10, 1))
        word = (1 << 20) | (5 << 15) | (4 << 12) | (30 << 7) | 3
        with self.assertRaisesRegex(ValueError, 'memory address is secret'):
            m.execute(m.decode(replace(raw, at, word, 4)), 'transform', 128, 1)

    def test_out_of_bounds_read_write_and_readonly_write_fail(self):
        raw = body()
        for old, word, reason in (
                (('lbu', 5, 10, 0), (16 << 20) | (10 << 15) | (4 << 12) | (5 << 7) | 3, 'out-of-bounds'),
                (('sb', 5, 10, 0), (5 << 20) | (10 << 15) | (16 << 7) | 0x23, 'out-of-bounds'),
                (('sb', 5, 10, 0), (5 << 20) | (11 << 15) | 0x23, 'read-only')):
            at = first(raw, lambda n, ins: ins == old)
            with self.subTest(old=old, reason=reason), self.assertRaisesRegex(ValueError, reason):
                m.execute(m.decode(replace(raw, at, word, 4)), 'transform', 128, 1)

    def test_schedule_read_before_initialization_fails(self):
        raw = body('expand')
        at = first(raw, lambda n, ins: ins == ('add', 31, 10, 5))
        word = (5 << 20) | (11 << 15) | (31 << 7) | 0x33
        with self.assertRaisesRegex(ValueError, 'read before schedule initialization'):
            m.execute(m.decode(replace(raw, at, word, 4)), 'expand', 128)

    def test_expansion_rejects_widened_word_stores(self):
        for bits in (128, 192, 256):
            raw = body('expand', bits)
            stores = [(pc, n) for pc, (n, ins) in m.decode(raw).items()
                      if ins[0] == 'sb' and ins[1] == 7]  # t2, initial/expanded words
            self.assertEqual(len(stores), 8)
            for at, n in stores:
                self.assertEqual(n, 4)
                word = int.from_bytes(raw[at:at + n], 'little')
                for width in (1, 2, 3):  # sh/sw/sd, never admitted as sb
                    changed = replace(raw, at, word | (width << 12), n)
                    with self.subTest(bits=bits, offset=at, width=width), self.assertRaises(ValueError):
                        m.decode(changed)

    def test_both_return_paths_and_all_scratch_clears_checked(self):
        for kind in ('expand', 'transform'):
            raw = body(kind)
            clears = [(pc, n, inst) for pc, (n, inst) in m.decode(raw).items()
                      if inst[0] == 'addi' and inst[2:] == (0, 0) and pc > len(raw) // 4]
            rejected = 0
            for at, n, _ in clears:
                # c.li scratch,1 rather than zero.
                changed = replace(raw, at, int.from_bytes(raw[at:at + n], 'little') | 4, n)
                failures = 0
                for inverse in ((0, 1) if kind == 'transform' else (0,)):
                    try:
                        m.execute(m.decode(changed), kind, 128, inverse)
                    except ValueError:
                        failures += 1
                self.assertGreater(failures, 0)
                rejected += 1
            self.assertGreaterEqual(rejected, 7 if kind == 'expand' else 14)

    def test_round_count_branch_extent_and_nontermination_fail(self):
        raw = body()
        at = first(raw, lambda n, ins: ins == ('addi', 12, 0, 9))
        with self.assertRaises(ValueError):
            m.execute(m.decode(replace(raw, at, 0x4629, 2)), 'transform', 128, 1)
        for word in (0x00060163, 0x7e060ee3):  # Middle of first instruction / outside body.
            with self.assertRaisesRegex(ValueError, 'branch escapes'):
                m.decode(replace(raw, 0, word, 4))
        with self.assertRaisesRegex(ValueError, 'step bound'):
            m.execute({0: (4, ('beq', 0, 0, 0))}, 'expand', 128)

    def test_unmodeled_register_and_public_arithmetic_semantics(self):
        self.assertEqual(m.calculate('add', ('key', 16), -4), ('key', 12))
        self.assertEqual(m.calculate('add', m.MASK, 1), 0)
        self.assertEqual(m.calculate('srl', m.MASK, 63), 1)
        self.assertEqual(m.calculate('xor', m.SECRET, 1), m.SECRET)
        with self.assertRaises(ValueError):
            m.calculate('or', ('key', 0), m.SECRET)
        with self.assertRaises(ValueError):
            m.calculate('add', m.UNKNOWN, 1)
        with self.assertRaisesRegex(ValueError, 'outside declared scratch'):
            m.execute({0: (4, ('addi', 2, 0, 0))}, 'expand', 128)

    def test_elf_machine_permissions_truncation_and_aliasing_rejected(self):
        nm, image = fixture()
        for offset, encoded in ((18, struct.pack('<H', 183)), (68, struct.pack('<I', 7)),
                                (96, struct.pack('<Q', len(image) + 1))):
            changed = image[:offset] + encoded + image[offset + len(encoded):]
            with self.assertRaises(ValueError):
                m.inspect(nm, changed)
        for changed in (image[:63], image[:100], image[:-1]):
            with self.assertRaises(ValueError):
                m.inspect(nm, changed)
        for changed in (nm.splitlines()[0], nm + '\n' + nm.splitlines()[0],
                        nm.replace('Kj10_Kjb0', 'Kj10_Kjd0')):
            with self.assertRaises(ValueError):
                m.inspect(changed, image)

    def test_changed_elf_bytes_are_analyzed_not_fixture_hashes_or_text(self):
        nm, image = fixture()
        symbol, address, size, _, _ = m.select(nm)[0]
        pos = m.mapped(image, address, size)
        changed = image[:pos] + b'\x00\x00' + image[pos + 2:]
        with self.assertRaisesRegex(ValueError, 'unmodeled instruction'):
            m.inspect(nm, changed)

    def test_execution_output_and_ambient_configuration_fail_closed(self):
        good = '\n'.join(line for bits in (128, 192, 256) for line in (
            'AES_FORCED_AUTHORITY: RiscVScalarAes',
            f'AES_ACCELERATED_LINKED_KAT: {bits}; six operations; clearing and quarantine checked')) + '\n'
        runner.output_check(good)
        for bad in ('', good + good, good.replace('RiscVScalarAes', 'ArmAes'), good.replace('256', '128')):
            with self.assertRaises(ValueError):
                runner.output_check(bad)
        with patch.object(runner.os, 'environ', {'RUSTFLAGS': ''}), \
             patch.object(runner.packaged, 'package_sources') as package, self.assertRaises(ValueError):
            runner.check('1.99.1')
        package.assert_not_called()

    def test_registry_covers_both_endpoints_and_all_four_consumers(self):
        registry = tomllib.loads((runner.packaged.ROOT / 'verification/checks.toml').read_text())
        checks = [c for c in registry['checks'] if c.get('category') == 'aes-riscv-linked']
        self.assertEqual(len(checks), 2)
        for endpoint, compiler in (('msrv', '1.90.0'), ('current', '1.99.1')):
            check = next(c for c in checks if c['id'] == f'riscv-linked-{endpoint}')
            self.assertEqual(check['command'], ['python3', 'scripts/aes/check-aes-riscv-linked.py', '--toolchain', compiler])
            self.assertIn('aes-riscv-linked', check['inputs'])
            self.assertIn('aes-accelerated-linked', check['inputs'])
            self.assertIn('aes-riscv', check['inputs'])
            markers = [f'AES_RISCV_LINKED_PASS: {compiler}; four QEMU consumers; bounded leaf and clearing review']
            markers += [f'AES_RISCV_LINKED_CONSUMER_PASS: {compiler} {route}-{panic}; six leaf bodies; nine public paths'
                        for route in ('direct', 'facade') for panic in ('abort', 'unwind')]
            markers += [f'AES_RISCV_LINKED_CLEANUP_PASS: {compiler} {route}-{panic}; three exact bodies'
                        for route in ('direct', 'facade') for panic in ('abort', 'unwind')]
            markers += [f'AES_RISCV_LINKED_SESSION_PASS: {compiler} {route}-{panic}; six bound block sessions'
                        for route in ('direct', 'facade') for panic in ('abort', 'unwind')]
            markers += [f'AES_RISCV_LINKED_CONSTRUCTOR_PASS: {compiler} {route}-{panic}; six bound key constructors'
                        for route in ('direct', 'facade') for panic in ('abort', 'unwind')]
            markers += [f'AES_RISCV_LINKED_PUBLIC_PASS: {compiler} {route}-{panic}; six bound public encryption paths'
                        for route in ('direct', 'facade') for panic in ('abort', 'unwind')]
            markers += [f'AES_RISCV_LINKED_SECRET_PASS: {compiler} {route}-{panic}; six bound secret output bodies; both directions'
                        for route in ('direct', 'facade') for panic in ('abort', 'unwind')]
            self.assertEqual(check['success']['unique_lines'], markers)
            self.assertIn('scripts/aes/aes_riscv_cleanup.py', registry['groups']['aes-riscv-linked']['paths'])
            self.assertIn('scripts/aes/aes_riscv_sessions.py', registry['groups']['aes-riscv-linked']['paths'])
            self.assertIn('scripts/aes/aes_riscv_constructors.py', registry['groups']['aes-riscv-linked']['paths'])
            self.assertIn('scripts/aes/riscv-constructors-review.json', registry['groups']['aes-riscv-linked']['paths'])
            self.assertIn('scripts/aes/aes_riscv_public.py', registry['groups']['aes-riscv-linked']['paths'])
            self.assertIn('scripts/aes/riscv-public-review.json', registry['groups']['aes-riscv-linked']['paths'])
            self.assertIn('scripts/aes/aes_riscv_secret.py', registry['groups']['aes-riscv-linked']['paths'])
            self.assertIn('scripts/aes/riscv-secret-review.json', registry['groups']['aes-riscv-linked']['paths'])
            self.assertNotIn('exact_tests', check['success'])
            self.assertIn('CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_RUSTFLAGS', check['reject_environment'])


if __name__ == '__main__':
    unittest.main()
