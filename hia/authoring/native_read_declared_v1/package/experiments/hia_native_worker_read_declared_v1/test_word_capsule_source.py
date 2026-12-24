"""Source admission and fixture controls; no native qualification is granted here."""
import hia_native_read_package_context as _package_context
import copy
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest
from unittest import mock
from hia_native_worker_read_declared_v1 import build_word_capsule as build

def fixture_collection(files):
    """Independent small one-volume encoding of the retained transport wire ABI."""
    files = dict(sorted(files.items()))
    volume = bytearray(struct.pack('<8s2Q', b'HIAREL01', len(files), 0))
    rows, expected = ([], {})
    for name, (mode, raw) in files.items():
        encoded = name.encode('ascii')
        start = len(volume) + 24 + len(encoded)
        volume.extend(struct.pack('<3Q', len(encoded), mode, len(raw)) + encoded + raw)
        rows.append(struct.pack('<5Q', len(encoded), mode, len(raw), 0, start) + sha256(raw).digest() + encoded)
        expected[name] = {'bytes': len(raw), 'sha256': sha256(raw).hexdigest(), 'mode': format(mode, '04o')}
    table = b''.join(rows)
    begin = 128 + len(table)
    outer = struct.pack('<8s7Q', b'HIASET01', 1, 1, len(files), begin, begin + len(volume), sum((len(raw) for _, raw in files.values())), 0)
    outer += struct.pack('<4Q', begin, len(volume), 0, len(files)) + sha256(volume).digest()
    return (outer + table + volume, expected)

def identity_fixture():
    inputs, _ = build.load_inputs()
    inputs = copy.deepcopy(inputs)
    rows = {}
    for index, (name, pin) in enumerate(inputs['physical_files'].items()):
        raw = bytearray(80)
        raw[:6] = b'\x7fELF\x02\x01'
        raw[18] = 62
        raw[32] = index
        rows[name] = (int(pin['mode'], 8), bytes(raw))
    raw_set, expected = fixture_collection(rows)
    for name, pin in expected.items():
        inputs['physical_files'][name].update(pin)
    return (inputs, raw_set, {name: rows[name][1] for name in build.ROLE_NAMES})

class CapsuleSourceControls(unittest.TestCase):

    def test_complete_preflight_cannot_write_launch_or_map(self):
        script = "\nimport os, sys, json\nsys.path.insert(0, sys.argv[1])\nmutating = {'os.mkdir','os.remove','os.rmdir','os.rename','os.link','os.symlink',\n'os.chmod','os.chown','os.truncate','os.utime','subprocess.Popen','os.system',\n'os.exec','os.posix_spawn','os.fork','mmap.__new__'}\ndef audit(event, args):\n    bad = event in mutating\n    if event == 'open':\n        bad = type(args[2]) is int and bool(args[2] & (os.O_WRONLY | os.O_RDWR |\n              os.O_CREAT | os.O_TRUNC | os.O_APPEND))\n    if bad:\n        raise RuntimeError('source-only capsule attempted ' + event)\nsys.addaudithook(audit)\nfrom hia_native_worker_read_declared_v1 import build_word_capsule\nprint(json.dumps(build_word_capsule.preflight(), sort_keys=True))\n"
        result = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', script, str(build.ROOT)]), cwd=build.ROOT, env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1'}, capture_output=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        row = json.loads(result.stdout)
        self.assertTrue(row['passed'] and row['source_after'])
        self.assertEqual(row['complete_core_source_files'], 4899)
        self.assertEqual(row['physical_files'], 27)
        self.assertEqual(row['native_target_entries'], 0)
        self.assertEqual(row['role_names'], list(build.ROLE_NAMES))
        self.assertTrue(all((row[key] is False for key in build.FALSE_BOUNDARIES)))

    def test_changed_manifest_cannot_replace_inventory_or_qualification(self):
        path = _package_context.package_input(build.HERE, 'WORD_CAPSULE_INPUTS.json')
        original_read = build.admission.read_regular
        value = json.loads(original_read(path))
        for field, other in [('core', build.launcher.HISTORICAL_CORE), ('physical_files', {}), ('role_names', list(reversed(build.ROLE_NAMES))), ('python_installation_identity_used', True), ('whole_worker_release_qualified', True)]:
            changed = copy.deepcopy(value)
            changed[field] = other
            raw = build.canonical(changed)

            def reader(p, *args, **kwargs):
                return raw if Path(p) == path else original_read(p, *args, **kwargs)
            with self.subTest(field=field), mock.patch.object(build.admission, 'read_regular', reader):
                with self.assertRaises(build.admission.SourceRefused):
                    build.load_inputs()

    def test_collection_binds_layout_modes_names_payload_and_complete_extent(self):
        files = {'alpha.bin': (256, b'payload-a'), 'beta': (320, b'payload-b')}
        raw, expected = fixture_collection(files)
        self.assertEqual(build.check_release_set(raw, expected), {k: v[1] for k, v in files.items()})
        variants = [raw[:-1], raw + b'\x00']
        for at in (0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 128, 136, 144, 152, 160, 168, 200, len(raw) - 1):
            changed = bytearray(raw)
            changed[at] ^= 1
            variants.append(bytes(changed))
        for index, changed in enumerate(variants):
            with self.subTest(index=index), self.assertRaises(build.admission.SourceRefused):
                build.check_release_set(changed, expected)
        with self.assertRaises(build.admission.SourceRefused):
            build.check_release_set(raw, dict(reversed(list(expected.items()))))
        altered = copy.deepcopy(expected)
        altered['beta']['mode'] = '0400'
        with self.assertRaises(build.admission.SourceRefused):
            build.check_release_set(raw, altered)

    def test_explicit_identity_has_acyclic_material_and_distinct_domains(self):
        inputs, raw_set, roles = identity_fixture()
        identity = build.make_identity(raw_set, inputs)
        self.assertEqual(identity['worker']['release_set'], build.admission.pin(raw_set))
        self.assertEqual(len(set(build.DOMAINS.values())), 4)
        self.assertFalse(identity['python_installation_identity_used'])
        self.assertNotIn('worker_sha256', identity['worker'])
        self.assertNotIn('native_helpers_sha256', identity['helpers'])
        self.assertNotIn('backend_sha256', identity['backend'])
        changed = copy.deepcopy(inputs)
        changed['components']['launcher']['producer']['commit'] = '0' * 40
        other = build.make_identity(raw_set, changed)
        self.assertNotEqual(other['bindings']['backend_sha256'], identity['bindings']['backend_sha256'])
        self.assertNotEqual(other['bindings']['worker_sha256'], identity['bindings']['worker_sha256'])
        self.assertEqual(other['bindings']['native_helpers_sha256'], identity['bindings']['native_helpers_sha256'])

    def test_dossier_helpers_presence_and_all_role_rows_are_explicit(self):
        inputs, raw_set, roles = identity_fixture()
        identity = build.make_identity(raw_set, inputs)
        catalog = _package_context.mapped_input(build.ROOT, build.CATALOG).read_bytes()
        capsule = build.make_capsule(catalog, identity, roles)
        at = 40 + 48 * 19
        self.assertEqual(struct.unpack_from('<8s4Q', capsule), (b'HIARCP01', 1, 19, len(capsule) - at, 0))
        for i, (name, raw) in enumerate(roles.items(), 1):
            self.assertEqual(struct.unpack_from('<2Q32s', capsule, 40 + (i - 1) * 48), (i, len(raw), sha256(raw).digest()))
        observed = build.wire(identity)
        self.assertEqual(struct.unpack_from('<8s6Q', capsule, at), (b'HIARWD01', 4300, 1, len(catalog), len(observed), len(observed), 0))
        self.assertEqual(capsule[at + 312:], catalog + observed + observed)
        self.assertTrue(all((identity[key] is False for key in build.FALSE_BOUNDARIES)))

    def test_changed_identity_catalog_role_or_order_is_refused(self):
        inputs, raw_set, roles = identity_fixture()
        identity = build.make_identity(raw_set, inputs)
        catalog = _package_context.mapped_input(build.ROOT, build.CATALOG).read_bytes()
        for field, value in [('implementation', 'python-worker'), ('python_installation_identity_used', True), ('whole_worker_release_qualified', True)]:
            other = copy.deepcopy(identity)
            other[field] = value
            with self.subTest(field=field), self.assertRaises(build.admission.SourceRefused):
                build.make_capsule(catalog, other, roles)
        altered = copy.deepcopy(identity)
        altered['backend']['integer_decimal_limit'] = 0
        with self.assertRaises(build.admission.SourceRefused):
            build.make_capsule(catalog, altered, roles)
        with self.assertRaises(build.admission.SourceRefused):
            build.make_capsule(catalog + b'\n', identity, roles)
        for other in (dict(reversed(list(roles.items()))), {**roles, build.ROLE_NAMES[0]: bytes(80)}):
            with self.assertRaises(build.admission.SourceRefused):
                build.make_capsule(catalog, identity, other)

    def test_unconfirmed_owner_cannot_publish_even_with_saved_products(self):
        for owner in ({}, {'status': 'OWNED_PROCESS_COMPLETED', 'returncode': 0}, {'status': 'OWNED_PROCESS_COMPLETED', 'returncode': 0, 'timed_out': True}):
            with self.subTest(owner=owner), self.assertRaises(build.admission.SourceRefused):
                build.check_native_result(Path('/not-read'), owner, b'', {}, b'', {}, {})

    def test_primary_failure_survives_cleanup_and_evidence_storage_failure(self):
        primary = TimeoutError('original qualification deadline')
        errors = [('source-recheck', RuntimeError('changed source'))]
        report = {'passed': True}
        with mock.patch.object(build, 'save', side_effect=OSError(28, 'injected evidence ENOSPC')):
            build.retain(Path('/not-created'), report, primary, errors)
        self.assertFalse(report['passed'])
        self.assertEqual([stage for stage, _ in errors], ['source-recheck', 'report-retention'])
        self.assertIn('ENOSPC', primary.__notes__[0])
        with mock.patch.object(build, 'save', side_effect=OSError(28, 'injected evidence ENOSPC')):
            with self.assertRaises(build.admission.SourceRefused):
                build.retain(Path('/not-created'), {'passed': True}, None, [])

    def test_original_capsule_domain_is_not_relabelled_as_current(self):
        original_read = build.admission.read_regular
        path = build.launcher.RETAINED / 'CAPSULE_SOURCE_PINS.json'
        prior_raw = original_read(path)
        prior = json.loads(prior_raw)
        current, _ = build.load_inputs()
        self.assertEqual(build.admission.pin(prior_raw), build.ORIGINAL_MANIFEST_PIN)
        self.assertEqual(current['retained_capsule_manifest'], build.ORIGINAL_MANIFEST_PIN)
        self.assertNotEqual(current['core'], prior['core'])
        self.assertNotEqual(current['catalog'], prior['catalog'])
        self.assertNotEqual(current['authority_image'], prior['authority_image'])
        self.assertEqual(current['baseline_authority_image'], prior['authority_image'])
        for name in ('launcher_platform', 'role_names', 'identity_domains', 'integer_decimal_limit', 'native_helpers_present', 'catalog_path', 'capsule_included_in_release_set', 'python_installation_identity_used'):
            self.assertEqual(current[name], prior[name])
        for name, other in (('core', current['core']), ('authority_image', {'bytes': 1, 'sha256': '0' * 64}), ('role_names', list(reversed(build.ROLE_NAMES)))):
            changed = copy.deepcopy(prior)
            changed[name] = other
            raw = build.canonical(changed)

            def read(candidate, *args, **kwargs):
                return raw if Path(candidate) == path else original_read(candidate, *args, **kwargs)
            with self.subTest(field=name), mock.patch.object(build.admission, 'read_regular', read):
                with self.assertRaises(build.admission.SourceRefused):
                    build.load_inputs()

    def test_current_installation_relation_is_checked_beyond_manifest_digests(self):
        original_read = build.admission.read_regular
        capsule_path = _package_context.package_input(build.HERE, 'WORD_CAPSULE_INPUTS.json')
        installation_path = _package_context.package_input(build.HERE, 'WORD_READ_SET_INPUTS.json')
        original = json.loads(original_read(capsule_path))
        installed = json.loads(original_read(installation_path))
        for field, other in (('core', build.launcher.HISTORICAL_CORE), ('physical_files', {}), ('catalog', {'bytes': 1, 'sha256': '0' * 64})):
            changed = copy.deepcopy(installed)
            changed[field] = other
            installation_raw = build.canonical(changed)
            capsule = copy.deepcopy(original)
            capsule['installation_inputs'] = build.admission.pin(installation_raw)
            capsule_raw = build.canonical(capsule)

            def read(candidate, *args, **kwargs):
                if Path(candidate) == installation_path:
                    return installation_raw
                if Path(candidate) == capsule_path:
                    return capsule_raw
                return original_read(candidate, *args, **kwargs)
            with self.subTest(field=field), mock.patch.object(build.admission, 'read_regular', read), mock.patch.object(build, 'MANIFEST_PIN', build.admission.pin(capsule_raw)):
                with self.assertRaises(build.admission.SourceRefused):
                    build.load_inputs()

    def test_word_relation_and_original_producer_are_not_just_new_manifest_hashes(self):
        original_read = build.admission.read_regular
        capsule_path = _package_context.package_input(build.HERE, 'WORD_CAPSULE_INPUTS.json')
        installation_path = _package_context.package_input(build.HERE, 'WORD_READ_SET_INPUTS.json')
        original = json.loads(original_read(capsule_path))
        installed = json.loads(original_read(installation_path))
        cases = (('launcher_source_contract', 'source_relation', 'authentication_policy_changed'), ('launcher_source_contract', 'source_relation', 'sha256_algorithm_changed'), ('launcher_source_contract', 'native_compile_or_pack_calls'), ('launcher_authority',))
        for keys in cases:
            changed = copy.deepcopy(installed)
            target = changed
            for key in keys[:-1]:
                target = target[key]
            key = keys[-1]
            target[key] = True if type(target[key]) is bool else 3 if type(target[key]) is int else {'bytes': 1, 'sha256': '0' * 64}
            installation_raw = build.canonical(changed)
            capsule = copy.deepcopy(original)
            capsule['installation_inputs'] = build.admission.pin(installation_raw)
            if keys[0] == 'launcher_source_contract':
                capsule['launcher_source_contract'] = copy.deepcopy(changed['launcher_source_contract'])
            else:
                capsule['authority_image'] = copy.deepcopy(changed['launcher_authority'])
            capsule_raw = build.canonical(capsule)

            def read(candidate, *args, **kwargs):
                if Path(candidate) == installation_path:
                    return installation_raw
                if Path(candidate) == capsule_path:
                    return capsule_raw
                return original_read(candidate, *args, **kwargs)
            with self.subTest(keys=keys), mock.patch.object(build.admission, 'read_regular', read), mock.patch.object(build, 'MANIFEST_PIN', build.admission.pin(capsule_raw)):
                with self.assertRaises(build.admission.SourceRefused):
                    build.load_inputs()

    def test_word_preflight_declares_real_loaded_helpers_before_recheck(self):
        script = "import hia_native_read_package_context as _package_context\nimport sys, json, base64, zlib\nfrom unittest.mock import patch\nsys.path.insert(0, sys.argv[1])\nfrom hia_native_worker_read_declared_v1 import build_word_capsule as b\nfrom hepta.hia_module_compiler_v9_producer import completed_owner\np = b.preflight()\nm, mraw = b.current.load_manifest()\nfrozen = b.extensions()\nbefore = b.launcher.carrier.imported_sources(m, frozen)\nb.word_install.word_source_contract()\nb.word_launcher.preload()\nb.launcher.entry_modules()\nfixture_raw = b.read(_package_context.package_input(b.HERE, 'WORD_LAUNCHER_INSTALL_FIXTURES.json'))\nassert b.admission.pin(fixture_raw) == b.WORD_FIXTURE_PIN\nfixture = json.loads(fixture_raw)\nfiles = {}\nfor name, row in fixture['original_files'].items():\n    assert row['encoding'] == 'base64-zlib'\n    data = zlib.decompress(base64.b64decode(row['data'], validate=True))\n    assert b.admission.pin(data) == {k: row[k] for k in ('bytes', 'sha256')}\n    files[name] = data\nassert set(files) == {'BUILD.json', 'hia-agent-read-launcher'}\ninstallation, _ = b.word_install.load_inputs()\nassert fixture['producer'] == installation['components']['launcher']['commit']\nassert fixture['tree'] == installation['components']['launcher']['tree']\nassert b.admission.pin(files['BUILD.json']) == installation['components']['launcher']['report']\nwith patch('subprocess.Popen', side_effect=AssertionError('native entry forbidden')):\n    b.word_install.admit_word_launcher(json.loads(files['BUILD.json']), installation, files['hia-agent-read-launcher'])\nassert b.launcher.carrier.imported_sources(m, frozen) == before\nassert p['loaded_sources'] == before\nassert p['native_target_entries'] == 0\nprint(json.dumps({'stable': True, 'entries': 0}))\n"
        done = subprocess.run(_package_context.current().test_python_argv([sys.executable, '-I', '-B', '-c', script, str(build.ROOT)]), cwd=build.ROOT, env={'PATH': '', 'PYTHONDONTWRITEBYTECODE': '1'}, capture_output=True, timeout=30, check=False)
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        self.assertEqual(json.loads(done.stdout), {'stable': True, 'entries': 0})

    def test_legacy_c245_word_capsule_is_refused_after_repin_and_relabelling(self):
        path = _package_context.package_input(build.HERE, 'WORD_CAPSULE_INPUTS.json')
        old_path = _package_context.mapped_input(build.ROOT, 'experiments/hia_native_worker_read_c245_v1/WORD_CAPSULE_INPUTS.json')
        original_read = build.admission.read_regular
        old_raw = original_read(old_path)
        old = json.loads(old_raw)
        current, _ = build.load_inputs()
        self.assertEqual(build.PROFILE, 'declared-native-word-read-capsule-development-v1')
        self.assertEqual(build.SCHEMA, 'hepta.hia.declared-native-word-read-capsule.v1')
        self.assertEqual(current['core'], _package_context.current().core)
        self.assertEqual(old['core'], {'commit': 'c245535dbccdc304c5076f36157d069c8d9952cf', 'tree': '8ac44bc4ca4cffba97bae50fc0190a9b3bfaa3ac'})
        relabelled = copy.deepcopy(old)
        for field in ('core', 'catalog', 'schema', 'profile'):
            relabelled[field] = current[field]
        for label, raw in (('original-c245', old_raw), ('relabelled-c245', build.canonical(relabelled))):

            def read(candidate, *args, **kwargs):
                return raw if Path(candidate) == path else original_read(candidate, *args, **kwargs)
            with self.subTest(case=label), mock.patch.object(build.admission, 'read_regular', read), mock.patch.object(build, 'MANIFEST_PIN', build.admission.pin(raw)):
                with self.assertRaises(build.admission.SourceRefused):
                    build.load_inputs()

    def test_current_capsule_oracle_rejects_foreign_core_commit_and_tree(self):
        value, raw = build.load_inputs()
        self.test_legacy_c245_word_capsule_is_refused_after_repin_and_relabelling()
        for field in ('commit', 'tree'):
            changed = copy.deepcopy(value)
            changed['core'][field] = '0' * 40
            with self.subTest(field=field), mock.patch.object(build, 'load_inputs', return_value=(changed, raw)):
                with self.assertRaises(AssertionError):
                    self.test_legacy_c245_word_capsule_is_refused_after_repin_and_relabelling()
if __name__ == '__main__':
    unittest.main()
