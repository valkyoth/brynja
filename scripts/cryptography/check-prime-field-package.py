"""Exercise the packaged field API, strict import controls and toy curve models."""
import json
import shutil

from math_archive import ENDPOINTS, ROOT, archived_math, require_archive_graph


def main():
    leaf = 'brynja-math-prime-field'
    fixture = ROOT / 'assurance/prime-field/consumer'
    with archived_math(leaf, fixture, 'prime-field-consumer') as (helpers, consumer, env, patches, manifests):
        run = helpers['run']
        archived = manifests[leaf].parent / 'tests'
        (consumer / 'tests/data').mkdir(parents=True)
        (consumer / 'tests/montgomery').mkdir()
        for name in ('field.rs', 'data/fp25519.txt', 'scalar.rs', 'data/scalar25519.txt',
                     'complete_formula.rs', 'montgomery/mod.rs'):
            shutil.copyfile(archived / name, consumer / 'tests' / name)
        flags = ['--locked', '--offline']
        run(['cargo', '+' + ENDPOINTS[0], *patches, 'generate-lockfile', '--offline'], consumer, env)
        probe = consumer / 'src/bin/probe.rs'
        probe.parent.mkdir()
        for version in ENDPOINTS:
            cargo = ['cargo', '+' + version, *patches]
            info = run(cargo + ['metadata', '--format-version=1', *flags], consumer, env)
            require_archive_graph(json.loads(info.stdout), manifests)
            for target, count in [(['--lib'], 1), (['--test', 'field'], 6), (['--test', 'scalar'], 2),
                                  (['--test', 'complete_formula'], 6)]:
                result = run(cargo + ['test', '--release', *target, *flags], consumer, env)
                if f'test result: ok. {count} passed; 0 failed; 0 ignored;' not in result.stdout:
                    raise ValueError(f'missing packaged field test result: {target}')
                if target == ['--test', 'complete_formula']:
                    names = {f'{prefix}_over_{field}' for field in ('f7', 'f11')
                             for prefix in ('all_representatives', 'montgomery::all_admitted_steps')}
                    for name in names | {'canonical_toy_residues', 'even_order_is_not_complete'}:
                        if f'test {name} ... ok' not in result.stdout.splitlines():
                            raise ValueError(f'missing packaged formula result: {name}')
            run(cargo + ['check', '--lib', '--target', 'thumbv7em-none-eabi', *flags], consumer, env)
            check = cargo + ['check', '--bin', 'probe', *flags, '--message-format=json']
            for expr, code in [('Fp25519::from_canonical_le(&[0; 32])', None),
                               ('Fp25519([0xff; 32])', 'E0423'),
                               ('Fp25519::from_canonical_le(&[0; 31])', 'E0308'),
                               ('Scalar25519::from_canonical_le(&[0; 32])', None),
                               ('Scalar25519([0xff; 32])', 'E0423'),
                               ('Scalar25519::from_canonical_le(&[0; 31])', 'E0308'),
                               ('(|_: &Fp25519| {})(&Scalar25519::reduce_wide_le(&[0; 64]))', 'E0308')]:
                probe.write_text(f'use brynja_math_prime_field::{{Fp25519, Scalar25519}};\nfn main() {{ let _ = {expr}; }}\n')
                if code is None:
                    run(check, consumer, env)
                else:
                    result = helpers['cargo_result'](check, consumer, env, timeout=90)
                    if not helpers['diagnostic_matches'](result, code):
                        raise ValueError(f'field API control did not reject with {code}')
            probe.unlink()
            print(f'25519 archives {version}: 30 field and 44 scalar vectors, import and type controls, Cortex-M: PASS')
            print(f'Packaged ECC toy models {version}: 34,984 complete-addition and 9,120 differential step cases: PASS')


if __name__ == '__main__':
    main()
