"""Screen the opt-in DER ownership fixture's generated cleanup paths, not whole binaries."""
import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / 'assurance/der-foundation/ownership'
TARGETS = ('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-musl', 'aarch64-apple-darwin',
           'x86_64-pc-windows-msvc', 'riscv64gc-unknown-linux-gnu', 'thumbv7em-none-eabi')
WIPE = 'zeroize_region_volatile'


def require(condition, label):
    if not condition:
        raise ValueError(f'DER cleanup evidence needs review: {label}')


def body(text, header):
    """Require one definition, never a declaration or debug metadata."""
    matches = re.findall(r'^' + header + r'[^\n]*\n(.*?)^\}', text, re.M | re.S)
    require(len(matches) == 1, header)
    return matches[0]


def guard_drops(encode, target):
    """Track actual guards, not unrelated Drop terminators or fixed MIR local numbers."""
    completed = set(re.findall(r'let (?:mut )?(_\d+): brynja_core::OwnedSecretRegion<', encode))
    partial = "(_1.0: brynja_core::SecretRegionInitialization<'_>)"
    expected = {False} if target == 'thumbv7em-none-eabi' else {False, True}
    seen = {'initialization': set(), 'completed': set()}
    for cleanup, block in re.findall(r'^    bb\d+( \(cleanup\))?: \{(.*?)^    \}', encode, re.M | re.S):
        for value in re.findall(r'^        drop\(([^\n]+)\) -> \[return: bb\d+, unwind', block, re.M):
            if value == partial:
                seen['initialization'].add(bool(cleanup))
            elif value in completed:
                seen['completed'].add(bool(cleanup))
    for name, edges in seen.items():
        require(edges == expected, f'{name} guard drop blocks')


def inspect(artifact, target):
    der = artifact('brynja_encoding_der', 'mir')
    encode = body(der, r'fn schema::secret::[^\n]+::encode\(_1: Destination')
    require(all(token in encode for token in ('::emit::', '::finish(', '::walk::')),
            'DER writer, finish and validation')
    guard_drops(encode, target)
    mir = artifact('brynja_core', 'mir')
    finish = body(mir, r'fn secret_memory::[^\n]+::finish\(_1: SecretRegionInitialization')
    require('drop(_1) ->' in finish, 'incomplete finish guard')
    ir = artifact('brynja_core', 'll')
    probe = artifact('der_ownership', 'll')
    assembly = artifact('der_ownership', 's')
    for owner in ('SecretRegionInitialization', 'OwnedSecretRegion'):
        drop = body(mir, rf'fn [^\n]+::drop\(_1: &mut {owner}')
        require(WIPE in drop, owner + ' MIR cleanup')
        drop_ir = body(ir, rf'define [^\n]+{owner}[^\n(]+4drop')
        require(re.search(r'call [^\n]+' + WIPE, drop_ir), owner + ' IR cleanup')
        require(re.search(r'(call|invoke) [^\n]+' + owner + r'[^\n(]+4drop', probe), owner + ' caller IR')
        require(re.search(r'^\s+(?:callq?|bl|b|jmp|tail)\s+[^\n]*' + owner + r'[^\n]*4drop',
                          assembly, re.M), owner + ' caller assembly')

    volatile = body(mir, 'fn ' + WIPE)
    require('volatile_store::<u8>' in volatile and 'const 0_u8' in volatile, 'MIR byte overwrite')
    wipe = body(ir, r'define [^\n]+' + WIPE)
    require('store volatile i8 0,' in wipe and 'fence syncscope("singlethread") seq_cst' in wipe,
            'volatile IR byte overwrite and compiler fence')
    asm = artifact('brynja_core', 's')
    label, = re.findall(r'^\S*' + WIPE + r'\S*:$', asm, re.M)
    loop = re.split(r'^\s*\.(?:cfi_endproc|fnend|section|size)\b', asm.split(label)[1], maxsplit=1, flags=re.M)[0]
    zero = {'x86_64': r'movb\s+\$0,', 'aarch64': r'strb\s+wzr,', 'riscv64gc': r'sb\s+zero,',
            'thumbv7em': r'mov(?:s|\.w)?\s+(r\d+), #0\b[\s\S]*?strb(?:\.w)?\s+\1,'}
    require(re.search(zero[target.split('-')[0]], loop), 'assembly byte overwrite')


def verify(directory, target):
    def artifact(name, ext):
        path, = directory.rglob(f'{name}-*.{ext}')
        return path.read_text()

    inspect(artifact, target)
    # Each control removes a required observation from an in-memory copy.
    # Require the intended diagnostic, not just an arbitrary parser error.
    for crate, ext, token, reason in (
        ('brynja_encoding_der', 'mir', '::finish(', 'DER writer, finish and validation'),
        ('brynja_encoding_der', 'mir', 'drop((_1.0: brynja_core::SecretRegionInitialization', 'initialization guard drop blocks'),
        ('brynja_encoding_der', 'mir', 'drop(_', 'completed guard drop blocks'),
        ('brynja_core', 'll', 'store volatile i8 0,', 'volatile IR byte overwrite and compiler fence'),
        ('der_ownership', 's', 'OwnedSecretRegion', 'OwnedSecretRegion caller assembly'),
        ('der_ownership', 's', 'SecretRegionInitialization', 'SecretRegionInitialization caller assembly'),
    ):
        def altered(name, suffix):
            original = artifact(name, suffix)
            return original.replace(token, 'absent') if (name, suffix) == (crate, ext) else original

        try:
            inspect(altered, target)
        except ValueError as exc:
            if str(exc) != 'DER cleanup evidence needs review: ' + reason:
                raise
        else:
            raise ValueError(f'negative control passed: {target} {reason}')


def main():
    # Cross-build only. There is no linker, platform execution or timing claim.
    env = {k: v for k, v in os.environ.items()
           if k in ('PATH', 'HOME', 'CARGO_HOME', 'RUSTUP_HOME', 'TMPDIR')}
    env.update(RUSTFLAGS='--emit=mir,llvm-ir,asm', RUSTUP_AUTO_INSTALL='0')
    for version in ('1.90.0', '1.100.1'):
        with tempfile.TemporaryDirectory(prefix='der-cleanup-') as tmp:
            subprocess.run(['cargo', '+' + version, 'build', '--locked', '--offline', '--release',
                            '--target-dir', tmp, *[x for t in TARGETS for x in ('--target', t)]],
                           check=True, timeout=180, env=env, cwd=FIXTURE)
            for target in TARGETS:
                verify(Path(tmp) / target, target)
                print(f'{version} {target}: DER cleanup MIR/IR/asm markers and six controls PASS')


if __name__ == '__main__':
    main()
