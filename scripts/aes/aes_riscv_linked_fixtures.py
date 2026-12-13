"""Shared runners and fixtures for the RV64 linked review tests."""

import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('riscv_linked_test', HERE / 'check-aes-riscv-linked.py')
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)
startup_runner = runner.packaged.module('rv64_startup_runner_test', HERE / 'check-aes-riscv-startup.py')
startup = startup_runner.review
m = runner.review
FIXTURES = json.loads((HERE / 'riscv-machine-fixtures.json').read_text())['bodies']


def body(kind='transform', bits=128):
    return bytes.fromhex(next(r['bytes'] for r in FIXTURES if (r['kind'], r['bits']) == (kind, bits)))


def fixture():
    image = bytearray(0x3000)
    image[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHI', image, 16, 2, 243, 1)
    struct.pack_into('<Q', image, 32, 64)
    struct.pack_into('<HHH', image, 52, 64, 56, 1)
    struct.pack_into('<IIQQQQQQ', image, 64, 1, 5, 0, 0x1000, 0, len(image), len(image), 0x1000)
    nm, position = [], 0x100
    for r in FIXTURES:
        kind, bits, raw = r['kind'], r['bits'], bytes.fromhex(r['bytes'])
        generic = (f'6expandKj{bits // 8:x}_Kj{(bits // 32 + 7) * 16:x}' if kind == 'expand'
                   else f'9transformKj{bits // 32 + 7:x}')
        symbol = f'_RINvNtNtCstest_17brynja_crypto_cpu3aes7riscv64{generic}_EB6_'
        nm.append(f'{position + 0x1000:016x} {len(raw):016x} t {symbol}')
        image[position:position + len(raw)] = raw
        position += len(raw)
    return '\n'.join(nm), bytes(image)


def replace(raw, at, word, n):
    return raw[:at] + word.to_bytes(n, 'little') + raw[at + n:]


def first(raw, predicate):
    return next(pc for pc, (n, inst) in m.decode(raw).items() if predicate(n, inst))


def cleanup_fixture(compiler, panic):
    # Small standalone ELF with independent known symbol addresses.
    _, original = fixture()
    image = bytearray(original)
    names = ('11brynja_core22secret_memory_volatile23zeroize_region_volatile',
             '30brynja_aes_accelerated_fixture9lifecycle13destroy_block',
             '30brynja_aes_accelerated_fixture9lifecycle6aes12811destroy_key')
    nm = []
    for index, name in enumerate(names):
        address = 0x1100 + index * 0x100
        raw = runner.cleanup.CLEAR[compiler] if index == 0 else runner.cleanup.destroy(compiler, panic, address, 0x1100)
        image[address - 0x1000:address - 0x1000 + len(raw)] = raw
        nm.append(f'{address:x} {len(raw):x} t _ZN{name}17h0123456789abcdefE')
    return '\n'.join(nm), bytes(image)


def session_fixture(compiler, panic):
    nm, original = fixture()
    image = bytearray(original + bytes(0x1000))
    # Original RX load remains [0x1000,0x4000); add RW data and PT_DYNAMIC.
    struct.pack_into('<H', image, 56, 3)
    struct.pack_into('<IIQQQQQQ', image, 120, 1, 6, 0x3000, 0x5000, 0, 0x1000, 0x1000, 0x1000)
    struct.pack_into('<IIQQQQQQ', image, 176, 2, 6, 0x3000, 0x5000, 0, 128, 128, 8)
    tags = ((2, 24), (5, 0x3c00), (6, 0x3c40), (10, 16), (11, 24), (20, 7), (23, 0x3c80), (0, 0))
    for i, (tag, value) in enumerate(tags):
        struct.pack_into('<qQ', image, 0x3000 + i*16, tag, value)
    image[0x2c00:0x2c10] = b'\0_Unwind_Resume\0'
    struct.pack_into('<IBBHQQ', image, 0x2c58, 1, 0x12, 0, 0, 0, 0)
    struct.pack_into('<QQq', image, 0x2c80, 0x5200, (1 << 32) | 5, 0)
    # Independently known stub at 0x3e00 loads GOT slot 0x5200.
    struct.pack_into('<IIII', image, 0x2e00, 0x1e17, 0x400e3e03, 0xe0367, 0x13)
    kernels = {bits: address for _, address, _, kind, bits in m.select(nm) if kind == 'transform'}
    resume = 0x3e00 if (compiler, panic) == ('1.90.0', 'unwind') else None
    for i, (direction, bits) in enumerate((d, b) for d in ('encrypt', 'decrypt') for b in (128, 192, 256)):
        address = 0x3000 + i*256
        raw = runner.sessions.template(compiler, panic, direction, address, kernels[bits], resume)
        image[address - 0x1000:address - 0x1000 + len(raw)] = raw
        symbol = f'_ZN17brynja_crypto_cpu3aes7Session10{direction}{bits}17h0123456789abcdefE'
        nm += f'\n{address:x} {len(raw):x} t {symbol}'
    return nm, bytes(image)


def constructor_fixture(compiler, panic):
    nm, original = fixture()
    image = bytearray(original + bytes(0x5000))
    struct.pack_into('<H', image, 56, 3)
    struct.pack_into('<IIQQQQQQ', image, 64, 1, 5, 0, 0x1000, 0, 0x6000, 0x6000, 0x1000)
    struct.pack_into('<IIQQQQQQ', image, 120, 1, 6, 0x6000, 0x9000, 0, 0x1000, 0x1000, 0x1000)
    struct.pack_into('<IIQQQQQQ', image, 176, 2, 6, 0x6000, 0x9000, 0, 128, 128, 8)
    text = b'\0_Unwind_Resume\0memcpy\0memset\0'
    image[0x5c00:0x5c00 + len(text)] = text
    tags = ((2, 72), (5, 0x6c00), (6, 0x6c40), (10, len(text)), (11, 24), (20, 7), (23, 0x6d00), (0, 0))
    for i, (tag, value) in enumerate(tags):
        struct.pack_into('<qQ', image, 0x6000 + i*16, tag, value)
    for i, name in enumerate((b'_Unwind_Resume', b'memcpy', b'memset')):
        struct.pack_into('<IBBHQQ', image, 0x5c40 + (i + 1)*24, text.index(name), 0x12, 0, 0, 0, 0)
        struct.pack_into('<QQq', image, 0x5d00 + i*24, 0x9200 + i*8, ((i + 1) << 32) | 5, 0)
        # Stub i at 0x6e00+i*16 loads slot 0x9200+i*8.
        struct.pack_into('<IIII', image, 0x5e00 + i*16, 0x2e17, ((0x400 - i*8) << 20) | 0xe3e03, 0xe0367, 0x13)
    names = ('11brynja_core22secret_memory_volatile23zeroize_region_volatile',
             '30brynja_aes_accelerated_fixture9lifecycle13destroy_block',
             '30brynja_aes_accelerated_fixture9lifecycle6aes12811destroy_key')
    for i, name in enumerate(names):
        address = 0x5000 + i*256
        raw = runner.cleanup.CLEAR[compiler] if i == 0 else runner.cleanup.destroy(compiler, panic, address, 0x5000)
        image[address - 0x1000:address - 0x1000 + len(raw)] = raw
        nm += f'\n{address:x} {len(raw):x} t _ZN{name}17h0123456789abcdefE'
    expansions = {bits: a for _, a, _, kind, bits in m.select(nm) if kind == 'expand'}
    for i, (kind, bits) in enumerate((k, b) for k in ('key', 'cached') for b in (128, 192, 256)):
        address = 0x3000 + i*512
        targets = {'clear': 0x5000, 'memcpy': 0x6e10}
        if kind == 'cached':
            targets.update(expand=expansions[bits], memset=0x6e20)
            if (compiler, panic) == ('1.90.0', 'unwind'):
                targets['resume'] = 0x6e00
        raw = runner.constructors.template(compiler, panic, kind, bits, address, targets)
        image[address - 0x1000:address - 0x1000 + len(raw)] = raw
        ending = '7new_key' if kind == 'key' else '10new_cached'
        nm += f'\n{address:x} {len(raw):x} t _ZN30brynja_aes_accelerated_fixture9lifecycle6aes{bits}{ending}17h0123456789abcdefE'
    return nm, bytes(image)


def public_fixture(compiler, panic):
    nm, original = constructor_fixture(compiler, panic)
    nm = '\n'.join(line for line in nm.splitlines() if 'new_key' not in line and 'new_cached' not in line)
    image = bytearray(original)
    leaves = {(kind, bits): a for _, a, _, kind, bits in m.select(nm)}
    for i, (kind, bits) in enumerate((k, b) for k in ('cached', 'ephemeral') for b in (128, 192, 256)):
        address = 0x3000 + i*0x300
        targets = {'clear': 0x5000, 'memcpy': 0x6e10, 'transform': leaves['transform', bits]}
        if kind == 'ephemeral':
            targets.update(expand=leaves['expand', bits], memset=0x6e20)
        if (compiler, panic) == ('1.90.0', 'unwind'):
            targets['_Unwind_Resume'] = 0x6e00
        raw = runner.public.template(compiler, panic, kind, bits, address, targets)
        image[address-0x1000:address-0x1000+len(raw)] = raw
        name = (f'30brynja_aes_accelerated_fixture9public{bits}' if kind == 'ephemeral'
                else f'17brynja_cipher_aes3aes9execution17Aes{bits}ExpandedKey20encrypt_block_public')
        nm += f'\n{address:x} {len(raw):x} t _ZN{name}17h0123456789abcdefE'
    return nm, bytes(image)


def secret_fixture(compiler, panic):
    nm, original = constructor_fixture(compiler, panic)
    nm = '\n'.join(line for line in nm.splitlines() if 'new_key' not in line and 'new_cached' not in line)
    image = bytearray(original)
    leaves = {(kind, bits): a for _, a, _, kind, bits in m.select(nm)}
    permits = {}
    for i, (direction, bits) in enumerate((d, b) for d in ('encrypt', 'decrypt') for b in (128, 192, 256)):
        address = 0x5300 + i*0x100
        resume = 0x6e00 if (compiler, panic) == ('1.90.0', 'unwind') else None
        raw = runner.sessions.template(compiler, panic, direction, address, leaves['transform', bits], resume)
        image[address-0x1000:address-0x1000+len(raw)] = raw
        nm += f'\n{address:x} {len(raw):x} t _ZN17brynja_crypto_cpu3aes7Session10{direction}{bits}17h0123456789abcdefE'
        permits[direction, bits] = address
    for i, (kind, bits) in enumerate((k, b) for k in ('cached', 'ephemeral') for b in (128, 192, 256)):
        address = 0x3000 + i*0x300
        targets = {'clear': 0x5000, 'memcpy': 0x6e10}
        if kind == 'cached':
            targets['transform'] = leaves['transform', bits]
        else:
            targets.update(expand=leaves['expand', bits], memset=0x6e20,
                           encrypt=permits['encrypt', bits], decrypt=permits['decrypt', bits])
        if (compiler, panic) == ('1.90.0', 'unwind'):
            targets['_Unwind_Resume'] = 0x6e00
        raw = runner.secret.template(compiler, panic, kind, bits, address, targets)
        image[address-0x1000:address-0x1000+len(raw)] = raw
        name = f'17Aes{bits}ExpandedKey' if kind == 'cached' else f'9Aes{bits}Key'
        nm += f'\n{address:x} {len(raw):x} t _ZN17brynja_cipher_aes3aes9execution{name}6secret17h0123456789abcdefE'
    return nm, bytes(image)


def startup_fixture(compiler, panic):
    nm, original = constructor_fixture(compiler, panic)
    image = bytearray(original + bytes(0x1000))
    # Leave room for the fourth program header before the first code body.
    relocated = []
    for name, address, size, _, _ in m.select(nm):
        pos = m.mapped(original, address, size)
        image[pos+0x200:pos+0x200+size] = original[pos:pos+size]
        relocated.append(f'{address+0x200:x} {size:x} t {name}')
    nm = '\n'.join(relocated)
    struct.pack_into('<H', image, 56, 4)
    struct.pack_into('<IIQQQQQQ', image, 232, 1, 4, 0x7000, 0xa000, 0, 0x1000, 0x1000, 0x1000)
    # Existing second import's fixed-size name slot now binds bcmp.
    name = image.index(b'memcpy\0', 0x5c00)
    image[name:name+7] = b'bcmp\0\0\0'
    address = 0x3000
    p = startup.policy(compiler, panic)
    raw = bytearray.fromhex(p['bytes'])
    targets = {kind+str(bits): a for _, a, _, kind, bits in m.select(nm)}
    targets.update(bcmp=0x6e10, memset=0x6e20)
    for c in p['calls']:
        offset = c['offset']
        raw[offset:offset+8] = runner.sessions.call(address+offset, targets[c['role']])
    offset = 0x7000
    for r in p['references']:
        value = startup.REFERENCE[r['role']]
        image[offset:offset+len(value)] = value
        startup.materialize(raw, r['high'], r['low'], address+r['high'], offset+0x3000)
        offset += len(value)
    image[0x2000:0x2000+len(raw)] = raw
    nm += f'\n{address:x} {len(raw):x} t _ZN30brynja_aes_accelerated_fixture7startup17h0123456789abcdefE'
    return nm, bytes(image)
