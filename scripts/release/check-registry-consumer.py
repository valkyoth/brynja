#!/usr/bin/env python3
"""Rehearse the public checkpoint using Cargo archives, never a registry upload."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import tomllib

from registry_baseline import install_baseline
from release_policy import ROOT, publish_plan, validate_repository


# (standalone package, feature, leaf item, compatibility item, facade forwarding)
ROUTES = (
    ('brynja-cipher-chacha', 'hazmat-chacha20', 'ChaCha20', 'chacha20::ChaCha20', True),
    ('brynja-cipher-aes', 'hazmat-aes-block', 'aes::Aes256Key', 'aes::Aes256Key', True),
    ('brynja-universal-hash-ghash', 'hazmat-ghash', 'ghash::Ghash', 'ghash::Ghash', True),
    ('brynja-aead-gcm', 'aes-gcm', 'aes_gcm::Aes256Gcm', 'aes_gcm::Aes256Gcm', True),
    ('brynja-aead-gcm', 'gmac', 'gmac::Aes256Gmac', 'gmac::Aes256Gmac', True),
)


def packaged_examples(run, src, examples):
    """Run the published examples with the same opt-ins as the README fixture."""
    spec = tomllib.loads((ROOT / 'assurance/crate-readmes/Cargo.toml').read_text())
    features = ['batch']
    snippets = []
    for name, blocks in sorted(examples.items()):
        dep = spec['dependencies'][name]
        features.extend(f'{name}/{feature}' for feature in dep.get('features', []))
        for body in blocks:
            content = json.dumps("```rust\n" + body + "```", ensure_ascii=False)
            snippets.append(f'#[doc = {content}]\npub struct Example{len(snippets)};\n')
    if not snippets:
        raise ValueError('no registry README examples')
    src.write_text(''.join(snippets))
    result = run(['test', '--offline', '--locked', '--doc', '--all-features',
                  '--features', ','.join(features)], check=True, text=True, stdout=subprocess.PIPE)
    totals = re.findall(r'test result: ok\. (\d+) passed; 0 failed; 0 ignored;', result.stdout)
    if sum(map(int, totals)) != len(snippets):
        raise ValueError(f'not all {len(snippets)} registry README examples ran: {result.stdout[-700:]}')
    return len(snippets)


def checkpoint_types(run, check, src):
    """Prove type identity across the six new packages and both HKDF imports."""
    src.write_text("""#![no_std]
use brynja::crypto::hkdf::{Prk, Sha3_256};
pub fn hkdf(p: Prk<'_, Sha3_256>) -> brynja_crypto::hkdf::Prk<'_, Sha3_256> { p }
pub fn der(v: brynja::pki::TagClass) -> brynja_encoding_der::TagClass { v }
pub fn shared_ber(v: brynja_encoding_asn1::TagClass) -> brynja::ber::TagClass { v }
pub fn shared_cer(v: brynja_encoding_asn1::TagClass) -> brynja::cer::TagClass { v }
pub fn ber(v: brynja_encoding_ber::BerLimits) -> brynja::ber::BerLimits { v }
pub fn cer(v: brynja_encoding_cer::CerLimits) -> brynja::cer::CerLimits { v }
pub fn ber_guard(v: brynja::ber::schema::secret::Destination<'_>)
    -> brynja_encoding_ber::schema::secret::Destination<'_> { v }
pub fn cer_guard(v: brynja::cer::schema::secret::Destination<'_>)
    -> brynja_encoding_cer::schema::secret::Destination<'_> { v }
pub fn mac(v: brynja_mac_poly1305::OneTimeKey<'_>)
    -> brynja::crypto::poly1305::OneTimeKey<'_> { v }
pub fn aead(v: brynja_aead_chacha20poly1305::Sealer<'_>)
    -> brynja::crypto::chacha20poly1305::Sealer<'_> { v }
""")
    # In particular, do not enable secret-output on the leaves here.
    # The façade must forward these two opt-ins itself.
    flags = ['--features', ','.join((
        'brynja-encoding-asn1', 'brynja-encoding-der', 'brynja-encoding-ber', 'brynja-encoding-cer',
        'brynja-mac-poly1305', 'brynja-aead-chacha20poly1305',
        'brynja/ber-secret-output', 'brynja/cer-secret-output', 'brynja/poly1305', 'brynja/chacha20poly1305',
    ))]
    for target in ([], ['--target', 'thumbv7em-none-eabi']):
        run(check + ['--lib', *flags, *target], check=True)


def rehearsal(tmp, dirty):
    plan = validate_repository()
    selected = {n: plan['crates'][n]['version'] for n in publish_plan(plan)}
    build = tmp / 'build'
    subprocess.run(['cargo', '+1.100.1', 'package', '--quiet', '--locked', '--offline',
                    '--no-verify', '--target-dir', build, *(['--allow-dirty'] if dirty else []),
                    *(arg for n in selected for arg in ('-p', n))], cwd=ROOT, check=True)
    # Use Cargo's staged local registry (including its index), not unpacked path patches.
    registry = build / 'package/tmp-registry'
    retained, digests = install_baseline(registry, plan)
    versions = {**retained, **selected}
    examples = {}
    for name, ver in versions.items():
        stem = f'{name}-{ver}'
        archive = registry / (stem + '.crate')
        if not name.startswith('brynja'):
            continue
        if name in selected:
            digests[name] = hashlib.sha256(archive.read_bytes()).hexdigest()
        with tarfile.open(archive) as tar:
            for file in (('README.md', 'LICENSE-APACHE', 'LICENSE-MIT') if name in selected else ()):
                if tar.extractfile(f'{stem}/{file}').read() != (ROOT/'crates'/name/file).read_bytes():
                    raise ValueError(f'{stem}: archive does not match {file}')
            examples[name] = re.findall(r'^```rust\n(.*?)^```$', tar.extractfile(
                f'{stem}/README.md').read().decode(), re.M | re.S)
    consumer = tmp / 'consumer'
    (consumer/'src').mkdir(parents=True)
    dependencies = sorted({r[0] for r in ROUTES} | {'brynja-legacy-hkdf', 'brynja-crypto', 'brynja'})
    manifest = ('[workspace]\n[package]\nname="registry-smoke"\n'
        'version="0.0.0"\nedition="2024"\n[features]\nbatch=[]\n'
        '[dependencies]\n' + ''.join(
        f'{n}={{version="={versions[n]}",default-features=false,optional={str(n not in dependencies).lower()}}}\n'
        for n in sorted(versions) if n.startswith('brynja')))
    (consumer/'src/lib.rs').write_text('#![no_std]\n')
    for compiler in ('1.90.0', '1.100.1'):
        # Intentionally resolve the entire graph, then use a different subset
        # per probe. Cargo 1.90 does not understand the Cargo lints table.
        lints = '' if compiler == '1.90.0' else '\n[lints.cargo]\nunused_dependencies="allow"\n'
        (consumer/'Cargo.toml').write_text(manifest + lints)
        env = {**os.environ, 'CARGO_HOME': str(tmp/compiler/'cargo-home'),
               'CARGO_TARGET_DIR': str(tmp/compiler/'target')}
        cmd = ['cargo', '+' + compiler, '--config', 'source.crates-io.replace-with="checkpoint"',
               '--config', 'source.checkpoint.local-registry=' + json.dumps(str(registry))]

        def run(args, **kwargs):
            return subprocess.run(cmd + args, cwd=consumer, env=env, **kwargs)

        if not (consumer/'Cargo.lock').exists():
            run(['generate-lockfile', '--offline'], check=True)
        resolved = tomllib.loads((consumer/'Cargo.lock').read_text())['package']
        if len(resolved) != len(versions) + 1 or {p['name'] for p in resolved} != set(versions) | {'registry-smoke'}:
            raise ValueError('incomplete or unexpected registry package graph')
        for p in resolved:
            if p['name'] == 'registry-smoke':
                continue
            n = p['name']
            if (not p.get('source', '').startswith('registry+') or p['version'] != versions[n]
                    or p['checksum'] != digests[n]):
                raise ValueError(f'consumer did not resolve the selected registry archive: {n}')
        check = ['check', '--offline', '--locked', '--quiet']
        src = consumer/'src/lib.rs'
        src.write_text('#![no_std]\n')
        # Resolve all packages, but avoid feature unification across independent
        # default-off probes (the AEAD itself legitimately needs raw ChaCha20).
        run(check + ['--all-features'], check=True)
        total = packaged_examples(run, src, examples)
        print(f'{compiler}: {total} examples from {len(examples)} registry READMEs passed', flush=True)
        checkpoint_types(run, check, src)
        for name, feature, leaf, compat, forwarded in ROUTES:
            leaf_path = name.replace('-', '_') + '::' + leaf
            module = leaf_path.rsplit('::', 1)[0]
            example, = (s for s in examples[name] if f'use {module}::' in s)
            src.write_text(f'#![no_std]\npub use {leaf_path} as Item;\n')
            rejected = run(check + ['--message-format=json'], capture_output=True, text=True)
            if rejected.returncode == 0 or not any(
                msg.get('reason') == 'compiler-message' and (msg['message'].get('code') or {}).get('code') == 'E0432'
                and any(span.get('is_primary') and span.get('file_name') == 'src/lib.rs'
                        for span in msg['message']['spans'])
                for msg in map(json.loads, rejected.stdout.splitlines())):
                raise ValueError(f'{compiler} {feature}: expected missing import with defaults off')
            imports = [(name, module), ('brynja-crypto', 'brynja_crypto::' + compat.rsplit('::', 1)[0])]
            if forwarded:
                imports.append(('brynja', 'brynja::crypto::' + compat.rsplit('::', 1)[0]))
            for owner, namespace in imports:
                # Enable just this route. Reuse the packaged public known answer,
                # changing only the import to exercise the compatibility route.
                (consumer/'src/main.rs').write_text(example.replace(f'use {module}::', f'use {namespace}::'))
                src.write_text(f'#![no_std]\npub use {namespace}::{compat.split("::")[-1]} as Item;\n')
                flags = ['--features', f'{owner}/{feature}']
                run(['run', '--locked', '--offline', '--quiet', *flags], check=True)
                run(check + ['--lib', '--target', 'thumbv7em-none-eabi', *flags], check=True)
                (consumer/'src/main.rs').unlink()
            params = "<'a,16>" if feature in ('aes-gcm', 'gmac') else "<'a>"
            source = (f'#![no_std]\npub fn via_crypto<\'a>(v:{leaf_path}{params})'
                      f' -> brynja_crypto::{compat}{params} {{ v }}\n')
            features = [f'{name}/{feature}', f'brynja-crypto/{feature}']
            if forwarded:
                source += (f'pub fn via_facade<\'a>(v:{leaf_path}{params})'
                           f' -> brynja::crypto::{compat}{params} {{ v }}\n')
                features.append(f'brynja/{feature}')
            src.write_text(source + 'pub use brynja_legacy_hkdf::Sha1Prk;\n')
            for target in ([], ['--target', 'thumbv7em-none-eabi']):
                run(check + ['--features', ','.join(features), *target], check=True)
        legacy, = examples['brynja-legacy-hkdf']
        src.write_text('#![no_std]\npub use brynja_legacy_hkdf::Sha1Prk;\n')
        (consumer/'src/main.rs').write_text(legacy)
        run(['run', '--locked', '--offline', '--quiet'], check=True)
        run(check + ['--lib', '--target', 'thumbv7em-none-eabi'], check=True)
        (consumer/'src/main.rs').unlink()
        print(f'{compiler}: registry-only known answers (15 cipher routes + legacy HKDF), type identity, default-off controls and Cortex-M compile passed')
    print(f'{len(selected)} candidate archives checked; no upload')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--working-tree', action='store_true', help='include uncommitted package edits for development')
    with tempfile.TemporaryDirectory(prefix='brynja-registry-rehearsal-') as tmp:
        rehearsal(Path(tmp), parser.parse_args().working_tree)
