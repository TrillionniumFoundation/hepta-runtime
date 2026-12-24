"""Source-only controls for current physical component capture and staging."""
import hia_native_read_package_context as _package_context
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from hia_native_worker_read_declared_v1 import current_inventory as build

def _independent_phase_input(name):
    context = _package_context.current()
    raw, _ = _package_context.regular(context.phase_path(name))
    _package_context.require(_package_context.pin(raw) == context.phase_pin(name),
                             'independent predecessor bytes differ')
    value = json.loads(raw, object_pairs_hook=_package_context.unique)
    catalog = {key: context.core_rows['docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json'][key]
               for key in ('bytes', 'sha256')}
    _package_context.require(type(value) is dict and value.get('core') == context.core
                             and value.get('catalog') == catalog,
                             'independent predecessor source identity differs')
    return value

class InventorySourceControls(unittest.TestCase):

    def test_public_preflight_has_complete_current_source_and_no_native_side_effects(self):
        script = "\nimport json,os,sys\nsys.path.insert(0,sys.argv[1])\nmutating={'os.mkdir','os.remove','os.rmdir','os.rename','os.link','os.symlink',\n'os.chmod','os.chown','os.truncate','os.utime','subprocess.Popen','os.system',\n'os.exec','os.posix_spawn','os.fork','mmap.__new__'}\ndef audit(event,args):\n    bad=event in mutating\n    if event=='open':\n        flags=args[2]\n        bad=type(flags) is int and bool(flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND))\n    if bad:raise RuntimeError('inventory source-only attempted '+event)\nsys.addaudithook(audit)\nfrom hia_native_worker_read_declared_v1 import current_inventory\nprint(json.dumps(current_inventory.preflight(),sort_keys=True))\n"
        result = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', script, str(build.ROOT)]), cwd=build.ROOT, env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1'}, capture_output=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        report = json.loads(result.stdout)
        self.assertTrue(report['passed'] and report['source_after'])
        self.assertEqual(report['complete_core_source_files'], build.current.FILES)
        self.assertEqual(report['physical_files'], 26)
        self.assertEqual(len(report['role_names']), 19)
        self.assertEqual(report['core'], build.current.CORE)
        self.assertEqual(report['catalog'], build.current.CATALOG)
        self.assertEqual(report['native_target_entries'], 0)
        self.assertFalse(report['launcher_included'])
        self.assertFalse(report['capsule_included'])
        self.assertTrue(all((report[key] is False for key in build.FALSE_BOUNDARIES)))

    def test_manifest_cannot_relabel_source_or_omit_physical_dependency(self):
        manifest, raw = build.load_inputs()
        path = _package_context.package_input(build.HERE, 'CURRENT_INVENTORY_INPUTS.json')
        reader = build.admission.read_regular
        changed = copy.deepcopy(manifest['physical_files'])
        del changed['module-3.bin']
        changes = [('core', {'commit': '0' * 40, 'tree': '0' * 40}), ('catalog', {'bytes': 0, 'sha256': '0' * 64}), ('physical_files', changed), ('role_names', list(reversed(manifest['role_names']))), ('component_results_promoted', True), ('launcher_included', True), ('whole_worker_release_qualified', True)]
        for key, value in changes:
            altered = copy.deepcopy(manifest)
            altered[key] = value
            encoded = build.canonical(altered)

            def read(p, *a, **kw):
                return encoded if Path(p) == path else reader(p, *a, **kw)
            with self.subTest(field=key), mock.patch.object(build.admission, 'read_regular', read):
                with self.assertRaises(build.admission.SourceRefused):
                    build.load_inputs()
        self.assertEqual(build.admission.pin(raw), build.MANIFEST_PIN)

    def test_actual_file_capture_refuses_bytes_modes_links_and_missing_member(self):
        with tempfile.TemporaryDirectory(prefix='hia-inventory-capture-') as temporary:
            root = Path(temporary)
            path = root / 'member'
            raw = b'bounded source control'
            path.write_bytes(raw)
            path.chmod(256)
            pin = build.admission.pin(raw)
            captured, identity = build.capture_file(root, 'member', pin, 256)
            self.assertEqual(captured, raw)
            self.assertEqual(build.capture_file(root, 'member', pin, 256), (raw, identity))
            for changed in ({'bytes': len(raw), 'sha256': '0' * 64}, {'bytes': len(raw) - 1, 'sha256': pin['sha256']}):
                with self.assertRaises(build.admission.SourceRefused):
                    build.capture_file(root, 'member', changed, 256)
            with self.assertRaises(build.admission.SourceRefused):
                build.capture_file(root, 'member', pin, 320)
            os.link(path, root / 'hardlink')
            with self.assertRaises(build.admission.SourceRefused):
                build.capture_file(root, 'member', pin, 256)
            (root / 'hardlink').unlink()
            path.unlink()
            with self.assertRaises(build.admission.SourceRefused):
                build.capture_file(root, 'member', pin, 256)
            path.symlink_to(root / 'absent')
            with self.assertRaises(build.admission.SourceRefused):
                build.capture_file(root, 'member', pin, 256)

    def test_parent_alias_and_unsafe_relative_names_are_refused(self):
        with tempfile.TemporaryDirectory(prefix='hia-inventory-parent-') as temporary:
            root = Path(temporary)
            directory = root / 'real'
            directory.mkdir()
            raw = b'parent control'
            (directory / 'member').write_bytes(raw)
            (directory / 'member').chmod(256)
            (root / 'alias').symlink_to(directory, target_is_directory=True)
            for name in ('alias/member', '../real/member', 'real//member', '/real/member'):
                with self.subTest(name=name), self.assertRaises(build.admission.SourceRefused):
                    build.capture_file(root, name, build.admission.pin(raw), 256)
            with self.assertRaises(build.admission.SourceRefused):
                build.capture_file(root / 'alias', 'member', build.admission.pin(raw), 256)

    def test_leaf_fifo_replacement_is_a_bounded_refusal(self):
        script = "\nimport os,sys,tempfile\nfrom pathlib import Path\nfrom unittest import mock\nsys.path.insert(0,sys.argv[1])\nfrom hia_native_worker_read_declared_v1 import current_inventory as b\nwith tempfile.TemporaryDirectory(prefix='hia-inventory-fifo-') as temporary:\n    root=Path(temporary);path=root/'member';path.write_bytes(b'');path.chmod(0o400)\n    original=os.open;changed=False\n    def opening(name,flags,*args,**kw):\n        global changed\n        if name=='member' and kw.get('dir_fd') is not None and not changed:\n            changed=True;path.unlink();os.mkfifo(path,0o400)\n            assert flags & os.O_NONBLOCK\n        return original(name,flags,*args,**kw)\n    with mock.patch.object(os,'open',opening):\n        try:b.capture_file(root,'member',b.admission.pin(b''),0o400)\n        except b.admission.SourceRefused:pass\n        else:raise AssertionError('replacement was accepted')\n    assert changed\n"
        result = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', script, str(build.ROOT)]), cwd=build.ROOT, env={'PATH': ''}, capture_output=True, timeout=3, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_capture_cleanup_closes_every_acquired_fd_and_keeps_primary(self):
        with tempfile.TemporaryDirectory(prefix='hia-inventory-cleanup-') as temporary:
            root = Path(temporary)
            path = root / 'member'
            raw = b'x'
            path.write_bytes(raw)
            path.chmod(256)
            primary = RuntimeError('original bounded read failure')
            opened = []
            closed = []
            opening = build.os.open
            closing = build.os.close

            def open_record(*args, **kwargs):
                fd = opening(*args, **kwargs)
                opened.append(fd)
                return fd

            def close_record(fd):
                closing(fd)
                closed.append(fd)
                if len(closed) == 1:
                    raise OSError(5, 'injected close evidence failure')
            with mock.patch.object(build.os, 'open', open_record), mock.patch.object(build.os, 'read', side_effect=primary), mock.patch.object(build.os, 'close', close_record):
                with self.assertRaises(RuntimeError) as caught:
                    build.capture_file(root, 'member', build.admission.pin(raw), 256)
            self.assertIs(caught.exception, primary)
            self.assertEqual(closed, list(reversed(opened)))
            for fd in opened:
                with self.assertRaises(OSError):
                    os.fstat(fd)
            self.assertTrue(any(('descriptor cleanup' in n for n in primary.__notes__)))

    def test_report_scope_cannot_promote_components_or_erase_original_limits(self):
        manifest, _ = build.load_inputs()
        for name, selection in manifest['components'].items():
            report = {'schema': selection['schema'], 'profile': selection['profile'], 'passed': True, 'phase': 'completed', 'core': build.current.CORE, 'catalog': build.current.CATALOG, 'source_after': True, 'mappings_closed': True, 'cleanup_errors': [], 'complete_core_source_files': build.current.FILES, 'complete_core_snapshot': manifest['core_snapshot'], 'retained_B3': manifest['retained_B3'], 'fresh_cold_campaign': None, 'native_compile_or_pack_calls': selection['native_compile_or_pack_calls'], 'native_calls': [{}] * selection['native_compile_or_pack_calls'], **{key: False for key in build.FALSE_BOUNDARIES}}
            if name == 'request':
                report['native_module_owner_calls'] = 20
            build.validate_report(name, report, selection, manifest)
            changes = [('passed', 1), ('complete_core_source_files', float(build.current.FILES)), ('native_compile_or_pack_calls', float(selection['native_compile_or_pack_calls'])), ('complete_core_source_files', 4388), ('native_calls', []), ('cleanup_errors', ['unresolved']), ('source_after', False), ('core', {'commit': 'a9f94bafdc63e455cbf3b521e4bfc84aaa417e0c', 'tree': 'ce84bd82f60f6a23f3293aab6b4a26fd79648555'}), ('fresh_cold_campaign', {'passed': True}), ('whole_worker_release_qualified', True)]
            if name == 'request':
                changes.append(('native_module_owner_calls', 20.0))
            for field, value in changes:
                altered = copy.deepcopy(report)
                altered[field] = value
                with self.subTest(component=name, field=field), self.assertRaises(build.admission.SourceRefused):
                    build.validate_report(name, altered, selection, manifest)

    def test_inventory_keeps_logical_and_physical_domains_separate(self):
        manifest, _ = build.load_inputs()
        record = build.inventory_record(manifest)
        self.assertEqual(len(record['role_names']), 19)
        self.assertEqual(len(record['files']), 26)
        self.assertEqual(record['physical_files'], 26)
        expected = _independent_phase_input('CURRENT_INVENTORY_INPUTS.json')
        expected_files = {name: {key: row[key] for key in
                                ('bytes', 'sha256', 'mode', 'kind', 'component')}
                          for name, row in expected['physical_files'].items()}
        self.assertEqual(record['files'], expected_files)
        self.assertEqual(sum((row['bytes'] for row in record['files'].values())),
                         sum((row['bytes'] for row in expected_files.values())))
        extras = set(record['files']) - set(record['role_names'])
        self.assertEqual(extras, {'module-0.bin', 'module-1.bin', 'module-2.bin', 'module-3.bin', 'hia-agent-store-init', 'hia-agent-batch-commit', 'hia-sqlite-agent-cost-sequence'})
        self.assertEqual(record['components'], manifest['components'])
        self.assertEqual(record['native_target_entries'], 0)
        self.assertFalse(record['component_results_promoted'])
        self.assertTrue(all((record[k] is False for k in build.FALSE_BOUNDARIES)))

    def test_staging_double_failure_preserves_original_and_attempts_source_recheck(self):
        manifest, raw = build.load_inputs()
        snapshot = ({}, b'baseline', {}, manifest, raw, {}, {})
        primary = RuntimeError('original component capture refusal')
        with tempfile.TemporaryDirectory(prefix='hia-inventory-failure-') as temporary:
            root = Path(temporary)
            roots = {name: root / name for name in build.COMPONENTS}
            for path in roots.values():
                path.mkdir()
            output = root / 'out'
            with mock.patch.object(build, 'source_snapshot', return_value=snapshot), mock.patch.object(build, 'capture_components', side_effect=primary), mock.patch.object(build, 'recheck_components') as recheck, mock.patch.object(build, 'recheck_sources', side_effect=ValueError('source changed')) as sources, mock.patch.object(build, 'save', side_effect=OSError(28, 'injected report ENOSPC')) as evidence:
                with self.assertRaises(RuntimeError) as caught:
                    build.build(roots, output)
            self.assertIs(caught.exception, primary)
            recheck.assert_called_once()
            sources.assert_called_once_with(snapshot)
            evidence.assert_called_once()
            self.assertEqual(evidence.call_args.args[0], output / 'BUILD.json')
            report = json.loads(evidence.call_args.args[1])
            self.assertFalse(report['passed'])
            self.assertEqual(report['error']['message'], str(primary))
            self.assertEqual(report['phase'], 'failed')
            self.assertEqual(report['native_target_entries'], 0)
            self.assertTrue(any(('inventory finalization' in n for n in primary.__notes__)))
            self.assertTrue(any(('ENOSPC' in n for n in primary.__notes__)))

    def test_output_must_not_alias_inputs_or_existing_source(self):
        with tempfile.TemporaryDirectory(prefix='hia-inventory-separation-') as temporary:
            root = Path(temporary)
            roots = {name: root / name for name in build.COMPONENTS}
            for path in roots.values():
                path.mkdir()
            for output in (roots['store'] / 'new', _package_context.package_input(build.HERE, 'new'), roots['carrier']):
                with self.subTest(output=output), mock.patch.object(build, 'source_snapshot') as capture:
                    with self.assertRaises(build.admission.SourceRefused):
                        build.build(roots, output)
                    capture.assert_not_called()
            wrong = {**roots, 'request': roots['business']}
            with mock.patch.object(build, 'source_snapshot') as capture:
                with self.assertRaises(build.admission.SourceRefused):
                    build.build(wrong, root / 'new')
                capture.assert_not_called()
class CostFlatModeControls(unittest.TestCase):

    def test_uninstalled_cost_flat_accepts_only_two_original_creation_modes(self):
        for mode in (0o600, 0o644):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix='hia-cost-mode-') as temporary:
                root = Path(temporary)
                path = root / 'cost.bin'
                raw = b'bounded uninstalled cost image'
                path.write_bytes(raw)
                path.chmod(mode)
                before = path.stat()
                captured, identity, observed = build.capture_cost_flat(root, path.name, build.admission.pin(raw))
                self.assertEqual((captured, observed), (raw, mode))
                self.assertEqual(build.capture_file(root, path.name, build.admission.pin(raw), mode), (raw, identity))
                self.assertEqual(build.admission.identity(path.stat()), build.admission.identity(before))

    def test_uninstalled_cost_flat_refuses_unknown_write_execute_and_special_modes(self):
        for mode in (0o400, 0o444, 0o620, 0o640, 0o660, 0o664, 0o666, 0o700, 0o744, 0o755, 0o1600, 0o2600, 0o4600):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix='hia-cost-reject-') as temporary:
                root = Path(temporary)
                path = root / 'cost.bin'
                path.write_bytes(b'cost')
                path.chmod(mode)
                with self.assertRaises(build.admission.SourceRefused):
                    build.capture_cost_flat(root, path.name, build.admission.pin(b'cost'))

    def test_installed_capture_keeps_exact_single_mode_api(self):
        with tempfile.TemporaryDirectory(prefix='hia-cost-strict-') as temporary:
            root = Path(temporary)
            path = root / 'member'
            path.write_bytes(b'original member')
            path.chmod(0o600)
            pin = build.admission.pin(b'original member')
            for mode in (0o400, 0o500, 0o644, (0o600, 0o644), [0o600, 0o644], True, None):
                with self.subTest(mode=mode), self.assertRaises(build.admission.SourceRefused):
                    build.capture_file(root, path.name, pin, mode)
            self.assertEqual(build.capture_file(root, path.name, pin, 0o600)[0], b'original member')

    def test_uninstalled_cost_flat_keeps_bytes_links_and_special_file_refusals(self):
        with tempfile.TemporaryDirectory(prefix='hia-cost-files-') as temporary:
            root = Path(temporary)
            path = root / 'cost.bin'
            raw = b'original cost'
            path.write_bytes(raw)
            path.chmod(0o600)
            pin = build.admission.pin(raw)
            for changed in ({'bytes': len(raw), 'sha256': '0' * 64}, {'bytes': len(raw) - 1, 'sha256': pin['sha256']}):
                with self.subTest(pin=changed), self.assertRaises(build.admission.SourceRefused):
                    build.capture_cost_flat(root, path.name, changed)
            os.link(path, root / 'hardlink')
            with self.assertRaises(build.admission.SourceRefused):
                build.capture_cost_flat(root, path.name, pin)
            (root / 'hardlink').unlink()
            path.unlink()
            path.symlink_to(root / 'missing')
            with self.assertRaises(build.admission.SourceRefused):
                build.capture_cost_flat(root, path.name, pin)
            path.unlink()
            os.mkfifo(path, 0o600)
            with self.assertRaises(build.admission.SourceRefused):
                build.capture_cost_flat(root, path.name, pin)

    def test_cost_mode_change_during_same_fd_capture_is_refused(self):
        for initial, changed in ((0o600, 0o644), (0o644, 0o600)):
            with self.subTest(initial=initial), tempfile.TemporaryDirectory(prefix='hia-cost-drift-') as temporary:
                root = Path(temporary)
                path = root / 'cost.bin'
                raw = b'cost changed during read'
                path.write_bytes(raw)
                path.chmod(initial)
                reading = build.os.read
                touched = []

                def read(fd, count):
                    value = reading(fd, count)
                    if not touched:
                        path.chmod(changed)
                        touched.append(fd)
                    return value
                with mock.patch.object(build.os, 'read', side_effect=read):
                    with self.assertRaises(build.admission.SourceRefused):
                        build.capture_cost_flat(root, path.name, build.admission.pin(raw))
                self.assertEqual(len(touched), 1)

    def test_cost_recheck_requires_original_observed_mode(self):
        for initial, changed in ((0o600, 0o644), (0o644, 0o600)):
            with self.subTest(initial=initial), tempfile.TemporaryDirectory(prefix='hia-cost-recheck-') as temporary:
                root = Path(temporary)
                path = root / 'cost.bin'
                raw = b'retained original cost'
                path.write_bytes(raw)
                path.chmod(initial)
                pin = build.admission.pin(raw)
                captured, identity, mode = build.capture_cost_flat(root, path.name, pin)
                retained = {('store', path.name): (captured, identity, pin, mode)}
                build.recheck_components({'store': root}, retained)
                path.chmod(changed)
                with self.assertRaises(build.admission.SourceRefused):
                    build.recheck_components({'store': root}, retained)

    def test_component_capture_records_cost_mode_without_widening_physical_members(self):
        for mode in (0o600, 0o644):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix='hia-cost-components-') as temporary:
                root = Path(temporary)
                roots = {name: root / name for name in build.COMPONENTS}
                report_raw = build.canonical({})
                for path in roots.values():
                    path.mkdir()
                    (path / 'BUILD.json').write_bytes(report_raw)
                    (path / 'BUILD.json').chmod(0o600)
                flat = roots['store'] / 'cost.bin'
                flat.write_bytes(b'cost')
                flat.chmod(mode)
                manifest = {'components': {name: {'report': build.admission.pin(report_raw)} for name in build.COMPONENTS},
                            'cost_flat': {'relative_path': flat.name, 'image': build.admission.pin(b'cost')},
                            'physical_files': {}}
                for index in range(26):
                    name = 'module-' + str(index) + '.bin'
                    raw = ('member-' + str(index)).encode()
                    path = roots['store'] / name
                    path.write_bytes(raw)
                    path.chmod(0o400)
                    manifest['physical_files'][name] = {'component': 'store', 'relative_path': name,
                        'mode': '0400', 'kind': 'Store-module', **build.admission.pin(raw)}
                with mock.patch.object(build, 'validate_report'), mock.patch.object(build, 'validate_members'), \
                        mock.patch.object(build, 'entry_modules', return_value=(None, None)):
                    _, products, retained = build.capture_components(roots, manifest)
                    self.assertEqual(len(products), 26)
                    self.assertEqual(retained['store', flat.name][3], mode)
                    self.assertTrue(all(retained['store', name][3] == 0o400 for name in manifest['physical_files']))
                    build.recheck_components(roots, retained)
                    (roots['store'] / 'module-0.bin').chmod(0o600)
                    with self.assertRaises(build.admission.SourceRefused):
                        build.capture_components(roots, manifest)

    def test_cost_capture_refuses_same_bytes_replacement_while_fd_is_held(self):
        with tempfile.TemporaryDirectory(prefix='hia-cost-inode-') as temporary:
            root = Path(temporary)
            path = root / 'cost.bin'
            raw = b'same bytes different inode'
            path.write_bytes(raw)
            path.chmod(0o600)
            replacement = root / 'replacement'
            replacement.write_bytes(raw)
            replacement.chmod(0o600)
            reading = build.os.read
            replaced = []

            def read(fd, count):
                value = reading(fd, count)
                if not replaced:
                    os.replace(replacement, path)
                    replaced.append(fd)
                return value
            with mock.patch.object(build.os, 'read', side_effect=read):
                with self.assertRaises(build.admission.SourceRefused):
                    build.capture_cost_flat(root, path.name, build.admission.pin(raw))
            self.assertEqual(len(replaced), 1)

if __name__ == '__main__':
    unittest.main()
