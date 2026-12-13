"""Legacy fixture routing and registry ownership checks for scoped releases."""

import copy
import contextlib
import hashlib
import io
import runpy
import tomllib
import unittest
from unittest.mock import patch

import release_crates as publisher
import release_policy
import registry_ownership as ownership
import registry_sequence as sequence
import registry_transport as transport
import scoped_release as scoped


class LegacyFixtureRouting(unittest.TestCase):
    def test_native_fixture_metadata_edits_still_require_review(self):
        root = scoped.ROOT
        policy = runpy.run_path(str(root / 'scripts/legacy-hash/legacy_final_acceptance.py'))
        check, read = policy['validate_native'], policy['read']
        check(root)
        for family in ('sha1', 'md5'):
            for name in ('Cargo.toml', 'Cargo.lock'):
                path = f'assurance/{family}-cpu-public-api/{name}'
                def changed(root, requested):
                    data = read(root, requested)
                    return data + '\n# unreviewed edit\n' if requested == path else data
                with self.subTest(path=path), patch.dict(check.__globals__, read=changed):
                    with self.assertRaisesRegex(ValueError, 'reopen evidence: ' + path):
                        check(root)

    def test_version_bumps_leave_frozen_inputs_and_use_current_manifest(self):
        root = scoped.ROOT
        frozen = tomllib.loads((root / 'scripts/legacy-hash/frozen-v02420.toml').read_text())
        self.assertEqual(frozen['baseline'], 'v0.24.20')
        for path, digest in frozen['files'].items():
            with self.subTest(path=path):
                self.assertEqual(hashlib.sha256((root / path).read_bytes()).hexdigest(), digest)
        base = root / 'assurance/legacy-hash-final'
        final = tomllib.loads((base / 'Cargo.toml').read_text())
        edge = final['dependencies']['brynja-legacy-hash-public-api-fixture']
        self.assertEqual((base / edge['path']).resolve(), root / 'assurance/legacy-hash-public-api/current')

    def test_current_consumer_tracks_leaf_pins_but_not_new_features_or_sources(self):
        root = scoped.ROOT
        validator = runpy.run_path(str(root / 'scripts/legacy-hash/legacy_acceptance.py'))
        base = root / validator['FIXTURE']
        frozen = tomllib.loads((base / 'Cargo.toml').read_text())
        current = tomllib.loads((base / 'current/Cargo.toml').read_text())
        leaves = {f'crates/{name}/Cargo.toml' for name in frozen['dependencies']}
        loaded = {path: (root / path).read_bytes() for path in leaves}
        check = validator['validate_current_manifest']
        check(loaded, frozen, current)
        name = 'brynja-legacy-md5'
        for key, value in [('version', '=99.0.0'), ('default-features', True), ('path', '/other')]:
            altered = copy.deepcopy(current)
            altered['dependencies'][name][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                check(loaded, frozen, altered)


class RegistryOwnership(unittest.TestCase):
    def test_first_upload_rejects_existing_names_and_resume_requires_indexed_owner(self):
        rows = {'retained_pins': (), 'crates': {'leaf': {'change': 'initial', 'publish': True, 'version': '0.1.0'}}}
        users = {'users': [{'kind': 'user', 'id': 17}]}
        entry = {'crate': 'leaf', 'num': '0.1.0', 'yanked': False}
        api = {'brynja/owners': users, 'leaf/owners': users}
        with patch.object(ownership, 'lookup', side_effect=api.get):
            trusted, active = sequence.reconcile(rows, ['leaf'], ['leaf'])
            self.assertFalse(active)
            self.assertEqual(trusted, {('user', 17)})
            api['leaf'] = {}  # Any existing name is a collision, even without this version.
            with self.assertRaises(ValueError):
                sequence.reconcile(rows, ['leaf'], ['leaf'])
            with self.assertRaises(ValueError):
                sequence.reconcile(rows, ['leaf'], [])
            api['leaf/0.1.0'] = {'version': entry}
            self.assertEqual(sequence.reconcile(rows, ['leaf'], []), (trusted, {'leaf': entry}))
            for key, value in [('crate', 'other'), ('num', '0.2.0'), ('yanked', True)]:
                with patch.dict(entry, {key: value}), self.assertRaises(ValueError):
                    ownership.indexed('leaf', '0.1.0', trusted)
            for bad in (None, {'users': []}, {'users': [{'kind': 'user', 'id': 18}]},
                        {'users': [{'kind': 'team', 'id': 17}]}, {'users': [{'id': 17}]}):
                with patch.dict(api, {'leaf/owners': bad}), self.assertRaises(ValueError):
                    sequence.reconcile(rows, ['leaf'], [])

    def test_retained_codec_dependency_must_be_owned_and_active_before_any_upload(self):
        packages = {
            'pki': {'dependencies': [{'name': 'der'}, {'name': 'other', 'kind': 'dev'}]},
            'der': {'dependencies': [{'name': 'asn1', 'optional': True}, {'name': 'external'}]},
            'asn1': {'dependencies': [{'name': 'core', 'kind': 'build'}]},
            'core': {'dependencies': []}, 'other': {'dependencies': []},
        }
        selected = ('der', 'pki')
        pins = release_policy.retained_pins(packages, selected)
        self.assertEqual(pins, ('asn1', 'core'))
        self.assertEqual(release_policy.retained_pins(packages, ()), ())
        plan = {'retained_pins': pins, 'crates': {
            name: {'version': '0.1.0', 'change': 'initial' if name in selected else 'unchanged'}
            for name in packages}}
        trusted = {'users': [{'kind': 'user', 'id': 17}]}
        api = {'brynja/owners': trusted}
        for name in pins:
            api[name + '/owners'] = trusted
            api[name + '/0.1.0'] = {'version': {'crate': name, 'num': '0.1.0', 'yanked': False}}
        with patch.object(ownership, 'lookup', side_effect=api.get):
            self.assertEqual(sequence.reconcile(plan, selected, selected), ({('user', 17)}, {}))
            for key, value in (
                ('asn1/owners', {'users': [{'kind': 'user', 'id': 18}]}),
                ('core/owners', {'users': []}),
                ('asn1/0.1.0', None),
                ('asn1/0.1.0', {'version': {'crate': 'asn1', 'num': '0.1.0', 'yanked': True}}),
                ('core/0.1.0', {'version': {'crate': 'core', 'num': '0.1.1', 'yanked': False}}),
            ):
                with self.subTest(key=key), patch.dict(api, {key: value}):
                    for status in (False, True):
                        with self.assertRaisesRegex(ValueError, 'ownership|registry owners'):
                            sequence.sequence(plan, selected, selected, self.fail, status=status)

    def test_network_failure_is_not_an_available_name(self):
        from urllib.error import HTTPError
        for code in (403, 429, 503):
            with patch.object(transport, 'delay'), patch.object(transport, 'urlopen', side_effect=HTTPError('url', code, '', {}, None)):
                with self.assertRaises(HTTPError):
                    ownership.available('leaf')
        for body in (b'null', b'[]', b'invalid'):
            with patch.object(transport, 'urlopen', return_value=io.BytesIO(body)):
                with self.assertRaises(ValueError):
                    ownership.available('leaf')

    def test_only_a_just_uploaded_name_can_bootstrap_with_one_trusted_uploader(self):
        trusted = {('user', 11), ('user', 12), ('team', 13)}
        version = {'version': {'crate': 'leaf', 'num': '0.1.0', 'yanked': False}}
        with patch.object(ownership, 'lookup', return_value=version):
            for current in (trusted, {('user', 11)}, {('team', 13)}, {('user', 12), ('user', 11)},
                            {('user', 11), ('user', 14)}, {('user', 14)}, set()):
                for fresh in (False, True):
                    with self.subTest(current=current, fresh=fresh), patch.object(ownership, 'owners', return_value=current):
                        if current == trusted or (fresh and current == {('user', 11)}):
                            ownership.indexed('leaf', '0.1.0', trusted, just_uploaded=fresh)
                        else:
                            with self.assertRaises(ValueError):
                                ownership.indexed('leaf', '0.1.0', trusted, just_uploaded=fresh)

    def test_owner_change_after_first_upload_stops_before_dependent(self):
        plan = {'stage': 'public', 'version': '0.30.6', 'retained_pins': (), 'crates': {
            'leaf': {'publish': True, 'change': 'initial', 'version': '0.1.0'},
            'brynja': {'publish': True, 'change': 'minor', 'version': '0.30.6'}}}
        api = {'brynja/owners': {'users': [{'kind': 'user', 'id': 17}]},
               'leaf/owners': {'users': [{'kind': 'user', 'id': 18}]}}
        def uploaded(name, **kwargs):
            if name == 'leaf':
                api['leaf/0.1.0'] = {'version': {'crate': 'leaf', 'num': '0.1.0', 'yanked': False,
                                                  'created_at': '2026-01-01T00:00:00Z'}}
        with contextlib.ExitStack() as ctx:
            ctx.enter_context(patch('sys.argv', ['release_crates.py', '--yes']))
            ctx.enter_context(patch.object(publisher, 'validate_repository', return_value=plan))
            ctx.enter_context(patch.object(publisher, 'publish_plan', return_value=('leaf', 'brynja')))
            for name in ('require_clean_tree', 'check_release_tag', 'run_preflight'):
                ctx.enter_context(patch.object(publisher, name))
            ctx.enter_context(patch.object(transport, 'wait_index'))
            ctx.enter_context(patch.object(sequence, 'package_checksum', return_value='a' * 64))
            ctx.enter_context(patch.object(transport, 'delay'))
            publish = ctx.enter_context(patch.object(publisher, 'publish', side_effect=uploaded))
            lookup = ctx.enter_context(patch.object(ownership, 'lookup', side_effect=api.get))
            ctx.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stderr = ctx.enter_context(contextlib.redirect_stderr(io.StringIO()))
            self.assertEqual(publisher.main(), 1)
            self.assertIn('cannot confirm project ownership', stderr.getvalue())
            publish.assert_called_once_with('leaf', dry_run=False, checked_candidate=True)
            self.assertEqual([c.args[0] for c in lookup.call_args_list].count('leaf'), 2)
            # A confirmed first upload with only the trusted individual must not
            # strand the dependent when the project also has a team owner.
            api['brynja/owners']['users'].append({'kind': 'team', 'id': 19})
            api['leaf/owners'] = {'users': [{'kind': 'user', 'id': 17}]}
            del api['leaf/0.1.0']
            publish.reset_mock()
            self.assertEqual(publisher.main(), 0)
            self.assertEqual([c.args[0] for c in publish.call_args_list], ['leaf', 'brynja'])
            with patch('sys.argv', ['release_crates.py', '--yes', '--start-at', 'brynja']):
                publish.reset_mock()
                self.assertEqual(publisher.main(), 1)
                publish.assert_not_called()
                api['leaf/owners'] = api['brynja/owners']
                self.assertEqual(publisher.main(), 0)
                publish.assert_called_once_with('brynja', dry_run=False, checked_candidate=True)
