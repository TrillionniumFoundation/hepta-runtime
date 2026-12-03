#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Physical Git/source controls for the explicit current distribution profile.

All images here are non-executable custody fixtures. No synthetic result is
compiler, release, installation or Worker qualification.
"""
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest


HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent


def load(path, label):
    spec = importlib.util.spec_from_file_location(label, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


original = load(HERE / 'hia_native_bootstrap_distribution.py', 'original_distribution_controls')
candidate = load(HERE / 'hia_native_current_distribution.py', 'current_distribution_controls')
tuple_reader = load(REPOSITORY / '.github/scripts/hia_current_native_ci.py', 'current_tuple_controls')


class CurrentDistributionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.source, self.published, self.runtime = (self.root / name for name in ('source', 'published', 'runtime'))
        self.source.mkdir()
        self.init(self.source)
        self.names = sorted(original.REQUIRED_SOURCES | {
            candidate.DRIVER_SOURCE, 'docs/HIA_SELFHOST_CORE_SUPPORT.json'})
        for name in self.names:
            self.write(self.source / name, b'non-executable source custody fixture: ' + name.encode())
        self.json(self.source / 'docs/HIA_NATIVE_SOURCE_AUTHORITY.json', {
            'schema': 'hepta.hia.native-source-authority.v1', 'paths': self.names})
        self.json(self.source / 'docs/HIA_SELFHOST_CORE_SUPPORT.json', {
            'schema': 'hepta.hia.selfhost-core-support.v1', 'profile': 'current-distribution-custody-fixture',
            'native_cold_qualification': {'schema': 'hepta.hia.selfhost-cold-replay.v2'},
            'source_identity': {'files': {name: self.pin(self.source / name)['sha256']
                for name in self.names if name != 'docs/HIA_SELFHOST_CORE_SUPPORT.json'}}})
        self.catalog = b'{"fixture":"identical catalog custody bytes"}\n'
        self.write(self.source / 'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json', self.catalog)
        self.bootstrap = self.source / original.PREFIX
        self.frontend = self.source / candidate.FRONTEND
        for name in (*original.ROOT_NAMES, original.ENTRY):
            self.write(self.bootstrap / 'bin' / name, b'non-executable initial image fixture: ' + name.encode(), 0o755)
        self.write(self.bootstrap / 'evidence/initial.json', b'{"historical_fixture_only":true}\n')
        self.write(self.bootstrap / 'manifest.json', b'{}\n')
        self.write(self.frontend / 'manifest.json', b'{}\n')
        self.write(self.frontend / 'bin/hia-subprocess-wheel', b'non-executable wheel custody fixture', 0o755)
        hashes = [self.pin(self.bootstrap / 'bin' / name)['sha256']
                  for name in (*original.ROOT_NAMES, original.ENTRY)]
        hashes.append(self.pin(self.frontend / 'bin/hia-subprocess-wheel')['sha256'])
        self.write(self.frontend / 'bin/hia-native-distribution',
            b'not an executable'.ljust(832, b'\0') + b''.join(bytes.fromhex(value) for value in hashes), 0o755)
        self.front_sources = {candidate.DRIVER_SOURCE: self.pin(self.source / candidate.DRIVER_SOURCE)}
        self.write(self.frontend / 'sources.hiasxm', candidate.source_manifest(self.front_sources))
        self.commit(self.source, 'F already contains all thirteen delivery paths')
        self.source_sha = self.git(self.source, 'rev-parse', 'HEAD')
        self.source_tree = self.git(self.source, 'rev-parse', 'HEAD^{tree}')
        subprocess.run(['git', 'clone', '--shared', '--template=', '--quiet', str(self.source), str(self.published)], check=True)
        self.bootstrap = self.published / original.PREFIX
        self.frontend = self.published / candidate.FRONTEND
        self.manifest = {
            'schema': 'hepta.hia.native-bootstrap-distribution.v1', 'target': 'linux-x86_64',
            'source': {'repository': 'TrillionniumFoundation/Hepta', 'commit': self.source_sha, 'tree': self.source_tree},
            'source_manifest': candidate.pin(candidate.source_manifest({name: self.pin(self.source / name) for name in self.names})),
            'executables': {name: {'path': 'bin/' + name, **self.pin(self.bootstrap / 'bin' / name)}
                for name in (*original.ROOT_NAMES, original.ENTRY)},
            'construction': {'fixture_only': True},
            'historical_initial_root_inputs': {'fixture_only': True},
            'historical_initial_root_source': {'fixture_only': True},
            'current_root_derivation': {'name': 'hia-cold-qualification-driver',
                'source_path': candidate.DRIVER_SOURCE, 'source': self.pin(self.source / candidate.DRIVER_SOURCE),
                'product': self.pin(self.bootstrap / 'bin/hia-cold-qualification-driver'),
                'whole_cold_qualification_claimed': False},
        }
        self.front_manifest = {
            'schema': 'hepta.hia.native-distribution-frontend.v1', 'target': 'linux-x86_64',
            'whole_cold_qualified': False, 'whole_native_distribution_qualified': False,
            'executables': {name: {'path': 'bin/' + name, **self.pin(self.frontend / 'bin' / name), 'mode': 0o500}
                for name in ('hia-native-distribution', 'hia-subprocess-wheel')},
            'source_manifest': {'path': 'sources.hiasxm', **self.pin(self.frontend / 'sources.hiasxm')},
            'native_sources': self.front_sources,
            'entry_binding': {'order': [*original.ROOT_NAMES, original.ENTRY, 'hia-subprocess-wheel'],
                              'sha256': hashes, 'table_offset': 832},
        }
        self.refresh_distribution()
        self.runtime.mkdir()
        self.init(self.runtime)
        for name in ('tests/hia_native_current_distribution.py', 'tests/hia_native_bootstrap_distribution.py',
                     'tests/hia_native_helper_mcp_integration.py', '.github/scripts/hia_current_native_ci.py',
                     '.github/scripts/hia_common_candidate.py'):
            self.write(self.runtime / name, (REPOSITORY / name).read_bytes())
        self.write(self.runtime / 'src/mcp/hia_tool_catalog.json', self.catalog)
        self.refresh_runtime()
        self.reader = load(self.runtime / 'tests/hia_native_current_distribution.py', 'actual_fixture_runtime_reader')

    @staticmethod
    def git(root, *arguments):
        return subprocess.check_output(['git', '-C', str(root), *arguments], text=True, stderr=subprocess.PIPE).strip()

    def init(self, root):
        self.git(root, 'init', '-q', '--template=', '--initial-branch=fixture')

    def commit(self, root, message, *, amend=False):
        self.git(root, 'add', '.')
        arguments = ['-c', 'user.name=HIA custody fixture', '-c', 'user.email=fixture@example.invalid',
                     '-c', 'commit.gpgsign=false', 'commit', '-qm', message]
        if amend:
            arguments.append('--amend')
        self.git(root, *arguments)

    @staticmethod
    def write(path, raw, mode=0o644):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(mode)

    def json(self, path, value):
        self.write(path, (json.dumps(value, indent=2, sort_keys=True) + '\n').encode())

    @staticmethod
    def pin(path):
        return candidate.pin(path.read_bytes())

    def refresh_distribution(self, *, update_front=True, amend=False):
        self.json(self.bootstrap / 'manifest.json', self.manifest)
        if update_front:
            self.front_manifest['bootstrap'] = {'manifest': self.pin(self.bootstrap / 'manifest.json'),
                'executables': {name: {key: row[key] for key in ('bytes', 'sha256')}
                    for name, row in self.manifest['executables'].items()}}
        self.json(self.frontend / 'manifest.json', self.front_manifest)
        self.commit(self.published, 'D refreshes both current manifests', amend=amend)
        self.distribution_sha = self.git(self.published, 'rev-parse', 'HEAD')

    def refresh_runtime(self, *, change=None):
        existing = (self.runtime / '.github/hia-current-native-source-tuple.json').exists()
        self.value = json.loads((REPOSITORY / '.github/hia-current-native-source-tuple.json').read_bytes())
        self.value.update(runtime_source='event-head', hepta_source=self.source_sha,
            hepta_source_tree=self.source_tree, hepta_distribution=self.distribution_sha,
            hepta_distribution_tree=self.git(self.published, 'rev-parse', 'HEAD^{tree}'),
            runtime_catalog=candidate.pin(self.catalog), hepta_catalog=candidate.pin(self.catalog))
        self.value['delivery'] = [{'path': name, **self.pin(self.published / name),
            'git_blob': self.git(self.published, 'rev-parse', 'HEAD:' + name),
            'git_mode': '100755' if '/bin/' in name else '100644'} for name in tuple_reader.DELIVERY]
        self.common = {'schema': 'hepta.runtime.common-native-source-tuple.v1', 'target': 'linux-x86_64',
            'current': {'hepta_source': {'commit': self.source_sha, 'tree': self.source_tree,
                                       'catalog_sha256': candidate.pin(self.catalog)['sha256']},
                'bootstrap_distribution': {'commit': self.distribution_sha,
                    'tree': self.value['hepta_distribution_tree'], 'parent': self.source_sha}},
            'historical_references': [{'hepta_source_commit': '1' * 40, 'bootstrap_distribution_commit': '2' * 40}]}
        if change is not None:
            change(self.value, self.common)
        self.json(self.runtime / '.github/hia-current-native-source-tuple.json', self.value)
        self.json(self.runtime / candidate.COMMON_TUPLE, self.common)
        self.commit(self.runtime, 'exact reviewed current Runtime fixture', amend=existing)
        self.runtime_sha = self.git(self.runtime, 'rev-parse', 'HEAD')

    def admit(self):
        return self.reader.admit_current_distribution(self.source, self.published,
            self.source_sha, self.distribution_sha, runtime=self.runtime, expected_runtime=self.runtime_sha)

    def stage(self):
        self.staging = self.root / 'staged'
        return self.reader.stage_current_distribution(self.source, self.published,
            self.source_sha, self.distribution_sha, self.staging, runtime=self.runtime,
            expected_runtime=self.runtime_sha)

    def staged(self):
        return self.reader.admit_staged_current_distribution(self.source, self.published,
            self.source_sha, self.distribution_sha, self.staging, runtime=self.runtime,
            expected_runtime=self.runtime_sha)

    def test_current_profile_admits_existing_delivery_and_stages_exact_private_bytes(self):
        binding, sources = self.admit()
        self.assertEqual(binding['admission_profile'], candidate.PROFILE)
        self.assertEqual(binding['source']['commit'], self.source_sha)
        self.assertEqual(binding['native_source_count'], len(self.names))
        self.assertFalse(binding['current_custody']['historical_qualification_inherited'])
        self.assertFalse(binding['current_custody']['whole_cold_qualified'])
        self.assertEqual(binding['current_custody']['retained_historical_bootstrap_members'], ['evidence/initial.json'])
        staged = self.stage()
        actual, following = self.staged()
        self.assertEqual(staged, actual)
        self.assertEqual(sources, following)
        self.assertEqual((self.staging / original.ENTRY).stat().st_mode & 0o777, 0o500)
        for name in self.names:
            self.assertEqual((self.staging / 'source' / name).read_bytes(), (self.source / name).read_bytes())
            self.assertEqual((self.staging / 'source' / name).stat().st_mode & 0o777, 0o400)
        self.assertFalse((self.staging / 'evidence').exists())

    def test_historical_default_does_not_accept_current_delivery(self):
        with self.assertRaisesRegex(RuntimeError, 'sole added directory'):
            original.admit_distribution(self.source, self.published, self.source_sha, self.distribution_sha)

    def test_current_checkout_materializes_parent_before_original_delta_gate(self):
        # The actual CI checkout must transport F as well as D. Git's history
        # view hides a shallow tip's real parent even though its raw commit
        # contains that parent, so the unchanged strict delta gate must refuse.
        origin = self.published
        shallow = self.root / 'shallow-distribution'
        subprocess.run(['git', 'clone', '--quiet', '--template=', '--depth=1',
                        origin.as_uri(), str(shallow)], check=True, capture_output=True)
        self.published = shallow
        self.assertEqual(self.git(shallow, 'rev-parse', 'HEAD'), self.distribution_sha)
        self.assertEqual(self.git(shallow, 'rev-parse', '--is-shallow-repository'), 'true')
        self.assertIn('parent ' + self.source_sha,
                      self.git(shallow, 'cat-file', 'commit', self.distribution_sha).splitlines())
        self.assertEqual(self.git(shallow, 'show', '-s', '--format=%P', self.distribution_sha), '')
        with self.assertRaisesRegex(ValueError, 'exactly the selected F as its sole parent'):
            self.admit()
        self.git(shallow, 'fetch', '--quiet', '--depth=2', 'origin', self.distribution_sha)
        self.assertEqual(self.git(shallow, 'show', '-s', '--format=%P', self.distribution_sha), self.source_sha)
        self.assertEqual(self.git(shallow, 'rev-parse', self.source_sha + '^{tree}'), self.source_tree)
        binding, sources = self.admit()
        self.assertEqual(binding['admission_profile'], candidate.PROFILE)
        self.assertEqual(binding['source']['commit'], self.source_sha)
        self.assertEqual(binding['distribution']['commit'], self.distribution_sha)
        self.assertEqual(set(sources), set(self.names))
        self.assertFalse(binding['current_custody']['whole_cold_qualified'])

    def test_explicit_CLI_uses_bound_current_reader_and_retains_profile(self):
        report, output = self.root / 'stage-report.json', self.root / 'cli-stage'
        self.reader.legacy.main(['--hepta', str(self.source), '--distribution', str(self.published),
            '--expected-hepta-source', self.source_sha, '--expected-distribution', self.distribution_sha,
            '--distribution-profile', candidate.PROFILE, '--runtime-source', str(self.runtime),
            '--expected-runtime-source', self.runtime_sha, '--output', str(output), '--report', str(report)])
        value = json.loads(report.read_bytes())
        self.assertEqual(value['status'], 'BOOTSTRAP_DISTRIBUTION_ADMITTED')
        self.assertEqual(value['distribution_profile'], candidate.PROFILE)
        self.assertFalse(value['fresh_native_cold_qualified'])
        self.assertEqual(value['binding']['current_custody']['runtime']['commit'], self.runtime_sha)
        self.assertEqual((output / original.ENTRY).read_bytes(), (self.bootstrap / 'bin' / original.ENTRY).read_bytes())

    def test_current_CLI_cannot_silently_use_historical_admission_without_Runtime(self):
        report, output = self.root / 'stage-report.json', self.root / 'cli-stage'
        with self.assertRaisesRegex(RuntimeError, 'exact Runtime source identity'):
            self.reader.legacy.main(['--hepta', str(self.source), '--distribution', str(self.published),
                '--expected-hepta-source', self.source_sha, '--expected-distribution', self.distribution_sha,
                '--distribution-profile', candidate.PROFILE, '--output', str(output), '--report', str(report)])
        self.assertEqual(json.loads(report.read_bytes())['status'], 'HOLD')
        self.assertFalse(output.exists())

    def test_cold_consumer_profile_keeps_the_ninth_tool_out_of_the_historical_domain(self):
        tests = load(HERE / 'test_hia_native_helper_mcp_integration.py', 'original_cold_profile_fixture')
        fixture = tests.NativeColdReadbackTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        helper = candidate.custody
        compiler, raw, old = helper.native_cold_for_profile(fixture.hepta, fixture.report_path, fixture.bootstrap)
        self.assertNotIn('native_set_installer_sha256', old)
        fixture.tools['hia-release-set'] = b'non-executable current-set custody fixture'
        fixture.save_bootstrap()
        with self.assertRaisesRegex(RuntimeError, 'tool inventory'):
            helper.native_cold_for_profile(fixture.hepta, fixture.report_path, fixture.bootstrap)
        current_compiler, current_raw, current = helper.native_cold_for_profile(
            fixture.hepta, fixture.report_path, fixture.bootstrap, candidate.PROFILE)
        self.assertEqual((compiler, raw), (current_compiler, current_raw))
        self.assertEqual(current['native_set_installer_sha256'], sha256(fixture.tools['hia-release-set']).hexdigest())
        with self.assertRaisesRegex(RuntimeError, 'unknown native distribution profile'):
            helper.native_cold_for_profile(fixture.hepta, fixture.report_path, fixture.bootstrap, 'automatic-fallback')

    def test_current_runtime_cannot_be_substituted_or_observed_from_another_root(self):
        with self.assertRaisesRegex(RuntimeError, 'checked-out source'):
            self.reader.current_tuple(self.runtime, 'a' * 40)
        with self.assertRaisesRegex(RuntimeError, 'selected ordinary Runtime root'):
            candidate.admit_current_distribution(self.source, self.published, self.source_sha,
                self.distribution_sha, runtime=self.runtime, expected_runtime=self.runtime_sha)

    def test_two_reviewed_runtime_fact_files_must_agree(self):
        self.refresh_runtime(change=lambda value, common: common['current'].update(bootstrap_distribution=None))
        with self.assertRaisesRegex(RuntimeError, 'identical reviewed F/D/catalog'):
            self.admit()

    def test_thirteen_delivery_inputs_cannot_be_missing_or_duplicated(self):
        for duplicate in (False, True):
            with self.subTest(duplicate=duplicate):
                def change(value, common):
                    value['delivery'].pop()
                    if duplicate:
                        value['delivery'].append(value['delivery'][0])
                self.refresh_runtime(change=change)
                with self.assertRaisesRegex(ValueError, 'thirteen|duplicate'):
                    self.admit()

    def test_D_must_be_sole_direct_child_of_F(self):
        self.git(self.published, '-c', 'user.name=HIA fixture', '-c', 'user.email=fixture@example.invalid',
                 '-c', 'commit.gpgsign=false', 'commit', '--allow-empty', '-qm', 'extra descendant')
        self.distribution_sha = self.git(self.published, 'rev-parse', 'HEAD')
        self.refresh_runtime()
        with self.assertRaisesRegex(ValueError, 'sole parent'):
            self.admit()

    def test_current_D_cannot_modify_source_outside_thirteen_paths(self):
        self.write(self.published / 'outside.txt', b'undeclared non-delivery change')
        self.refresh_distribution(amend=True)
        self.refresh_runtime()
        with self.assertRaisesRegex(ValueError, 'outside|derived|delivery'):
            self.admit()

    def test_bootstrap_manifest_cannot_rebind_F_or_complete_native_source(self):
        for field in ('source', 'source_manifest'):
            with self.subTest(field=field):
                original_row = dict(self.manifest[field])
                self.manifest[field]['tree' if field == 'source' else 'sha256'] = 'f' * (40 if field == 'source' else 64)
                self.refresh_distribution(amend=True)
                self.refresh_runtime()
                with self.assertRaisesRegex(RuntimeError, 'exact F/source|entire physical native source'):
                    self.admit()
                self.manifest[field] = original_row

    def test_frontend_must_bind_exact_bootstrap_manifest(self):
        self.front_manifest['bootstrap']['manifest']['sha256'] = 'f' * 64
        self.refresh_distribution(update_front=False, amend=True)
        self.refresh_runtime()
        with self.assertRaisesRegex(RuntimeError, 'complete actual bootstrap manifest'):
            self.admit()

    def test_frontend_binding_is_read_from_actual_image_bytes(self):
        target = self.frontend / 'bin/hia-native-distribution'
        raw = bytearray(target.read_bytes())
        raw[832] ^= 1
        self.write(target, raw, 0o755)
        self.front_manifest['executables']['hia-native-distribution'].update(self.pin(target))
        self.refresh_distribution(amend=True)
        self.refresh_runtime()
        with self.assertRaisesRegex(RuntimeError, 'actual frontend image'):
            self.admit()

    def test_frontend_source_table_cannot_rebind_a_source_even_with_consistent_own_hash(self):
        rows = {candidate.DRIVER_SOURCE: {'bytes': 2, 'sha256': 'f' * 64}}
        self.write(self.frontend / 'sources.hiasxm', candidate.source_manifest(rows))
        self.front_manifest['source_manifest'].update(self.pin(self.frontend / 'sources.hiasxm'))
        self.front_manifest['native_sources'] = rows
        self.refresh_distribution(amend=True)
        self.refresh_runtime()
        with self.assertRaisesRegex(RuntimeError, 'complete F native source bytes'):
            self.admit()

    def test_no_qualification_claim_is_inherited_from_a_current_frontend_manifest(self):
        self.front_manifest['whole_cold_qualified'] = True
        self.refresh_distribution(amend=True)
        self.refresh_runtime()
        with self.assertRaisesRegex(RuntimeError, 'different qualification domain'):
            self.admit()

    def test_assume_unchanged_does_not_hide_actual_delivery_or_source_drift(self):
        for root, name in ((self.published, original.PREFIX + '/bin/' + original.ROOT_NAMES[0]),
                           (self.source, candidate.DRIVER_SOURCE)):
            path = root / name
            raw = path.read_bytes()
            self.git(root, 'update-index', '--assume-unchanged', name)
            path.write_bytes(b'changed physical bytes')
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'Git|physical|complete|mode'):
                self.admit()
            path.write_bytes(raw)
            self.git(root, 'update-index', '--no-assume-unchanged', name)

    def test_delivery_hardlink_is_refused_even_when_git_bytes_match(self):
        target = self.bootstrap / 'bin' / original.ROOT_NAMES[0]
        os.link(target, self.root / 'second-image-link')
        with self.assertRaisesRegex(ValueError, 'ordinary|link|regular'):
            self.admit()

    def test_delivery_untracked_file_and_empty_directory_are_refused(self):
        path = self.bootstrap / 'extra'
        path.write_bytes(b'unlisted')
        with self.assertRaisesRegex(ValueError, 'clean'):
            self.admit()
        path.unlink()
        path.mkdir()
        with self.assertRaisesRegex(RuntimeError, 'undeclared physical paths'):
            self.admit()

    def test_staged_image_and_source_drift_and_extra_report_are_refused(self):
        self.stage()
        for target in (self.staging / original.ENTRY, self.staging / 'source' / candidate.DRIVER_SOURCE):
            raw, mode = target.read_bytes(), target.stat().st_mode & 0o777
            target.chmod(0o600)
            target.write_bytes(b'forged receipt cannot authorize these bytes')
            target.chmod(mode)
            with self.subTest(path=str(target)), self.assertRaisesRegex(RuntimeError, 'staged native'):
                self.staged()
            target.chmod(0o600)
            target.write_bytes(raw)
            target.chmod(mode)
        (self.staging / 'forged-admission.json').write_text('{"status":"PASS"}\n')
        with self.assertRaisesRegex(RuntimeError, 'undeclared paths'):
            self.staged()

    def selection(self, *, event='push', source='', distribution=''):
        common = load(self.runtime / '.github/scripts/hia_common_candidate.py', 'fixture_common_selector')
        report = self.root / 'selection.json'
        env = self.root / 'github-env'
        self.assertEqual(common.select(types.SimpleNamespace(runtime_source=self.runtime,
            expected_runtime_source=self.runtime_sha, event=event, source=source, distribution=distribution,
            output=report, github_env=env)), 0)
        return types.SimpleNamespace(runtime_source=self.runtime, expected_runtime_source=self.runtime_sha,
            selection=report, output=self.root / 'profile.json', github_env=env)

    def test_automatic_selection_names_current_profile_without_qualifying_it(self):
        args = self.selection()
        self.assertEqual(self.reader.select_profile(args), 0)
        report = json.loads(Path(args.output).read_bytes())
        self.assertEqual(report['profile'], candidate.PROFILE)
        self.assertFalse(report['qualification_executed'])
        self.assertFalse(report['installed_qualified'])
        self.assertEqual(Path(args.github_env).read_text().splitlines(), [
            'HEPTA_SOURCE_SHA=' + self.source_sha,
            'HEPTA_BOOTSTRAP_DISTRIBUTION_SHA=' + self.distribution_sha,
            'HIA_BOOTSTRAP_DISTRIBUTION_PROFILE=' + candidate.PROFILE])

    def test_explicit_historical_selection_uses_original_profile(self):
        args = self.selection(event='workflow_dispatch', source='1' * 40, distribution='2' * 40)
        self.assertEqual(self.reader.select_profile(args), 0)
        report = json.loads(Path(args.output).read_bytes())
        self.assertEqual(report['profile'], candidate.LEGACY_PROFILE)
        self.assertEqual(report['selection']['classification'], 'historical_reference')

    def test_manual_historical_profile_remains_independent_of_a_missing_current_D(self):
        def missing(value, common):
            value.update(state='HOLD_MISSING_DERIVED_DISTRIBUTION', hepta_distribution=None,
                         hepta_distribution_tree=None, delivery=[])
            common['current']['bootstrap_distribution'] = None
        self.refresh_runtime(change=missing)
        args = self.selection(event='workflow_dispatch', source='1' * 40, distribution='2' * 40)
        self.assertEqual(self.reader.select_profile(args), 0)
        report = json.loads(Path(args.output).read_bytes())
        self.assertEqual(report['profile'], candidate.LEGACY_PROFILE)
        self.assertFalse(report['qualification_executed'])
        with self.assertRaisesRegex(ValueError, 'missing current D'):
            self.admit()

    def test_automatic_selection_cannot_forge_historical_fallback(self):
        args = self.selection(event='workflow_dispatch', source='1' * 40, distribution='2' * 40)
        report = json.loads(Path(args.selection).read_bytes())
        report['trigger_event'] = 'push'
        self.json(Path(args.selection), report)
        with self.assertRaisesRegex(RuntimeError, 'original trigger'):
            self.reader.select_profile(args)

    def test_profile_requires_the_exact_original_tuple_admission_and_a_fresh_output(self):
        args = self.selection()
        report = json.loads(Path(args.selection).read_bytes())
        valid = Path(args.selection).read_bytes()
        report['runtime_source']['tree'] = 'f' * 40
        self.json(Path(args.selection), report)
        with self.assertRaisesRegex(RuntimeError, 'original tuple admission'):
            self.reader.select_profile(args)
        self.assertFalse(Path(args.output).exists())
        Path(args.selection).write_bytes(valid)
        Path(args.output).write_bytes(b'original outcome must remain unchanged')
        with self.assertRaisesRegex(RuntimeError, 'new ordinary profile report'):
            self.reader.select_profile(args)
        self.assertEqual(Path(args.output).read_bytes(), b'original outcome must remain unchanged')


if __name__ == '__main__':
    unittest.main()
