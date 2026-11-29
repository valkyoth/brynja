"""Inspect the equality barrier operand in a linked Linux x86-64 equality test.

This is a narrow regression screen for the two reviewed compiler endpoints,
not a timing test, proof of spill erasure, or portable assembly contract.
"""
import re
import subprocess
import sys


def check(binary):
    text = subprocess.check_output(
        ['llvm-objdump', '-d', '-C', '--no-show-raw-insn', '--x86-asm-syntax=intel', binary],
        text=True)
    sections = re.split(r'(?m)^([0-9a-f]+) <(.+)>:\s*$', text)
    functions = {}
    for address, name, body in zip(sections[1::3], sections[2::3], sections[3::3]):
        ops = [' '.join(line.split()) for line in
               re.findall(r'(?m)^\s*[0-9a-f]+:\s+([^\n]+)', body)]
        functions[int(address, 16)] = (name, ops)

    for width in (2048, 3072, 4096):
        (ops,) = [ops for name, ops in functions.values()
                  if re.fullmatch(rf'equality::compare_{width}(?:::h[0-9a-f]{{16}})?', name)]
        transfers = [(i, re.fullmatch(r'jmp 0x([0-9a-f]+) <.+>', op))
                     for i, op in enumerate(ops) if 'compiler_barrier' in op]
        if len(transfers) != 1:
            raise ValueError(f'{width}: expected exactly one barrier transfer')
        i, jump = transfers[0]
        if not jump or not i or ops[i - 1] != 'sete dil':
            raise ValueError(f'{width}: barrier must receive the normalized equality result')
        name, barrier = functions[int(jump[1], 16)]
        if not name.startswith('brynja_core::constant_time::barrier::compiler_barrier::') or barrier[:4] != [
                'mov byte ptr [rsp - 0x1], dil', 'lea rax, [rsp - 0x1]',
                'movzx eax, byte ptr [rsp - 0x1]', 'ret']:
            raise ValueError(f'{width}: unreviewed barrier body')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('usage: check-fixed-limb-equality.py LINKED_EQUALITY_TEST')
    check(sys.argv[1])
    print('Three equality consumers pass only a normalized byte to the reviewed barrier.')
