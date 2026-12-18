# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Component readback controls with synthetic source fixtures, never native runs."""
import copy
import builtins
import json
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import public_current_build_custody as custody
import public_current_member_compiler as current
import public_observation_build as observation
import public_process_wait_build as wait
import public_compact_dispatch_build as compact
import public_host_processes_build as host_processes
import test_hia_current_build_custody as fixtures

BUILDERS = (observation, wait, compact)


class CapturedCustodySourceControls(unittest.TestCase):
    def fixture(self):
        fixture = fixtures.CurrentBuildCustodyControls.fixture(self)
        fixture.owner.runtime = fixture.root / 'controlled-runtime'
        path = fixture.owner.runtime / custody.SELF
        path.parent.mkdir(parents=True)
        path.write_bytes(custody.SOURCE_BYTES)
        return fixture, path

    def test_all_four_loaders_execute_bound_bytes_despite_a_cached_substitute(self):
        for builder in (*BUILDERS, host_processes):
            with self.subTest(builder=builder.__name__):
                fixture, path = self.fixture()
                cached = types.SimpleNamespace(SOURCE_BYTES=path.read_bytes(),
                    compiler_fields=mock.Mock(side_effect=AssertionError('cached code executed')))
                with mock.patch.dict(sys.modules, {'public_current_build_custody': cached}):
                    loaded = builder.load_current_custody(fixture.owner)
                    fields = loaded.compiler_fields(fixture.owner)
                    second = builder.load_current_custody(fixture.owner)
                self.assertIsNot(loaded, cached)
                self.assertIsNot(loaded, second)
                self.assertEqual(loaded.SOURCE_BYTES, path.read_bytes())
                self.assertEqual(fields['compiler_custody'], fixture.metadata['compiler_custody'])
                cached.compiler_fields.assert_not_called()

    def test_unbound_source_refuses_before_any_source_execution(self):
        for builder in (*BUILDERS, host_processes):
            with self.subTest(builder=builder.__name__):
                fixture, path = self.fixture()
                path.write_bytes(b"raise AssertionError('unbound helper was executed')\n")
                with self.assertRaisesRegex(ValueError, 'executable source is not bound'):
                    builder.load_current_custody(fixture.owner)

    def test_noncurrent_owner_refuses_before_source_access(self):
        for builder in (*BUILDERS, host_processes):
            with self.subTest(builder=builder.__name__):
                owner = types.SimpleNamespace(_v2=True, _recheck=mock.Mock())
                with self.assertRaisesRegex(ValueError, 'admitted CurrentPublicCompiler'):
                    builder.load_current_custody(owner)
                owner._recheck.assert_not_called()

    def test_self_read_cannot_hide_a_source_change_after_capture(self):
        for builder in (*BUILDERS, host_processes):
            with self.subTest(builder=builder.__name__):
                fixture, path = self.fixture()

                def changed(raw, filename, *args, **kwargs):
                    code = builtins.compile(raw, filename, *args, **kwargs)
                    path.write_bytes(raw + b'\n# changed after captured compilation\n')
                    return code

                with mock.patch.object(builder, 'compile', side_effect=changed, create=True):
                    with self.assertRaisesRegex(ValueError, 'captured executable source changed'):
                        builder.load_current_custody(fixture.owner)


class CurrentComponentReadbackControls(unittest.TestCase):
    def fixture(self, builder, *, legacy=False):
        fixture = fixtures.CurrentBuildCustodyControls.fixture(self)
        owner = fixture.owner
        if legacy:
            owner = types.SimpleNamespace(_recheck=mock.Mock(), identity={'commit': '1' * 40},
                                          compiler_sha256='a' * 64)
        image = fixture.manifest.parent / 'module.image.bin'
        report = {'status': 'NATIVE_BUILD_PASS', 'compiler': copy.deepcopy(owner.identity),
            **custody.compiler_fields(owner), 'process_image_entries': 57,
            'components': {str(index): {'synthetic_source_control': True} for index in range(50)},
            'inputs': {str(image): builder.pin(image.read_bytes())},
            'public_route_qualified': False, 'whole_runtime_qualified': False,
            'production_activated': False}
        path = fixture.root / 'CONSTRUCTION.json'
        path.write_bytes(builder.encoded(report))
        report['construction'] = {'path': str(path), **builder.pin(path.read_bytes())}
        return fixture, owner, report, image, path

    def test_all_three_readbacks_accept_actual_current_custody_without_single_image(self):
        for builder in BUILDERS:
            with self.subTest(builder=builder.__name__):
                _, owner, report, _, _ = self.fixture(builder)
                self.assertIs(builder.recheck_dependencies(owner, report), report)
                self.assertNotIn('compiler_image_sha256', report)
                self.assertFalse(report['production_activated'])

    def test_legacy_single_image_readback_stays_accepted(self):
        for builder in BUILDERS:
            with self.subTest(builder=builder.__name__):
                _, owner, report, _, _ = self.fixture(builder, legacy=True)
                self.assertIs(builder.recheck_dependencies(owner, report), report)
                self.assertEqual(report['compiler_image_sha256'], 'a' * 64)
                self.assertNotIn('compiler_custody', report)

    def test_current_public_copy_drift_still_fails_the_original_physical_readback(self):
        for builder in BUILDERS:
            with self.subTest(builder=builder.__name__):
                _, owner, report, image, _ = self.fixture(builder)
                image.write_bytes(b'changed public image copy')
                with self.assertRaisesRegex(ValueError, 'construction input changed'):
                    builder.recheck_dependencies(owner, report)

    def test_current_original_producer_drift_is_not_hidden_by_unchanged_public_copy(self):
        for builder in BUILDERS:
            with self.subTest(builder=builder.__name__):
                fixture, owner, report, _, _ = self.fixture(builder)
                (fixture.original / 'build.json').write_bytes(b'changed original build receipt')
                with self.assertRaisesRegex(ValueError, 'original producer'):
                    builder.recheck_dependencies(owner, report)

    def test_compiler_substitution_cannot_reenter_through_a_component_report(self):
        for builder in BUILDERS:
            with self.subTest(builder=builder.__name__):
                _, owner, report, _, _ = self.fixture(builder)
                report['compiler_image_sha256'] = 'e' * 64
                with self.assertRaisesRegex(ValueError, 'compiler custody changed'):
                    builder.recheck_dependencies(owner, report)

    def test_component_counts_and_complete_construction_record_still_bind(self):
        for builder in BUILDERS:
            for change in ('count', 'record'):
                with self.subTest(builder=builder.__name__, change=change):
                    _, owner, report, _, path = self.fixture(builder)
                    if change == 'count':
                        report['process_image_entries'] = 56
                    else:
                        data = json.loads(path.read_bytes())
                        data['production_activated'] = True
                        path.write_bytes(builder.encoded(data))
                    with self.assertRaisesRegex(ValueError, 'construction identity|construction receipt'):
                        builder.recheck_dependencies(owner, report)


class CurrentHostHelperSourceControls(unittest.TestCase):
    """The compiler and ELF subprocess observations below are explicit fixtures."""
    def prepare(self):
        fixture = fixtures.CurrentBuildCustodyControls.fixture(self)
        root = fixture.root / 'runtime'
        root.mkdir()
        source = (fixture.original / fixture.metadata['source']).read_bytes()
        files = {'native/host_processes_linux.hepta': source,
            'authoring/host_processes_linux/helper.S': b'controlled assembly input; never assembled\n',
            'scripts/public_host_processes_build.py': (ROOT / 'scripts/public_host_processes_build.py').read_bytes(),
            custody.SELF: custody.SOURCE_BYTES}
        for name, raw in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        adapter = types.SimpleNamespace(
            compiler_fields=mock.Mock(side_effect=AssertionError('cached helper code executed')))
        fixture.owner.runtime = root
        fixture.owner.binding['sources'].update({name: current.pin(raw) for name, raw in files.items()})
        fixture.owner.compile = mock.Mock(return_value=fixture.manifest)
        output = fixture.root / 'helper-build'
        output.mkdir()
        return fixture, root, output, adapter

    @staticmethod
    def controlled_subprocess(argv, **kwargs):
        if argv[0] == 'ld':
            (Path(kwargs['cwd']) / 'host-processes-helper').write_bytes(b'\x7fELFcontrolled-source-test-output')
        return types.SimpleNamespace(returncode=0, stderr=b'',
            stdout=b'There are no relocations' if argv[0] == 'readelf' else b'')

    def test_current_constructor_retains_original_producer_and_actual_owner_fields(self):
        fixture, root, output, adapter = self.prepare()
        with mock.patch.dict(sys.modules, {'public_current_build_custody': adapter}), \
                mock.patch.object(host_processes.subprocess, 'run', side_effect=self.controlled_subprocess):
            images, report = host_processes.build_dependencies(root, fixture.owner, output)
        fixture.owner.compile.assert_called_once_with('public-host-processes-linux-helper',
            root / 'native/host_processes_linux.hepta', standalone=None, buffer_profile='standard')
        self.assertNotIn('compiler_image_sha256', report)
        self.assertEqual(report['compiler_custody'], fixture.metadata['compiler_custody'])
        self.assertEqual(report['current_member_custody']['original_build_receipt']['path'],
                         str(fixture.original / 'build.json'))
        self.assertFalse((fixture.manifest.parent / 'build.json').exists())
        self.assertTrue(images['host_processes_helpers'].read_bytes().startswith(b'HPHLP001'))
        self.assertFalse(report['production_activated'])

    def test_history_capacity_cannot_enter_the_standard_helper_boundary(self):
        fixture, root, output, adapter = self.prepare()
        source = fixture.original / fixture.metadata['source']
        manifest = fixture.owner._compile_admitted('history-member', source, source.read_bytes(), 'history.v1')
        fixture.owner.compile.return_value = manifest
        with mock.patch.dict(sys.modules, {'public_current_build_custody': adapter}), \
                mock.patch.object(host_processes.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'original capacity profile'):
                host_processes.build_dependencies(root, fixture.owner, output)
            run.assert_not_called()

    def test_producer_drift_during_construction_prevents_terminal_build_report(self):
        fixture, root, output, adapter = self.prepare()

        def changed(argv, **kwargs):
            result = self.controlled_subprocess(argv, **kwargs)
            (fixture.original / 'build.json').write_bytes(b'changed producer during controlled assembly')
            return result

        with mock.patch.dict(sys.modules, {'public_current_build_custody': adapter}), \
                mock.patch.object(host_processes.subprocess, 'run', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'original producer'):
                host_processes.build_dependencies(root, fixture.owner, output)
        self.assertFalse((output / 'public-host-processes-helper-fresh/BUILD.json').exists())


if __name__ == '__main__':
    unittest.main()
