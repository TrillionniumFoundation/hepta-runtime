#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Fresh-profile metadata refusals using the original physical evidence reader.

Fixtures below are explicitly synthetic metadata. They do not instantiate a
current compiler, execute native code, or qualify a cold/G3/public graph. The
complete original constructor is retained through a byte-exact source inverse.
"""
from contextlib import contextmanager
from pathlib import Path
import argparse
import copy
import hashlib
import json
import os
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
CORE = None
SELECTION = None


def load(name, path):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


g3 = load('_fresh_domain_g3_controls', ROOT / 'scripts/public_hia_service_g3.py')
base = load('_fresh_domain_base_controls', ROOT / 'scripts/public_hia_service_compiler.py')
admission = load('_fresh_domain_admission_controls',
                 ROOT / 'scripts/service_current_g3/current_consumer_admission.py')
author = load('_fresh_domain_recipe_author_controls', HERE / 'generate_profile.py')
ORIGINAL = (ROOT / g3.FRESH_PROFILE_BASE['path']).read_bytes()


def source_before_complete_read_pools(raw):
    """Invert only the complete reviewed successor reader binding."""
    if type(raw) is not bytes or {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()} != {'bytes': 60375, 'sha256': '8ee98ff9d48acaf64928aa187bdce4f01dbe0d6ad35b932d833cf2422b3c3c21'}:
        raise ValueError('complete ordered-read G3 source differs')
    before = b"    'current_consumer_admission.py': '6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd',\n"
    after = b"    'current_consumer_admission.py': 'f0d2c9703400db0c33d7d6734607e4ac79142bbf6a3b6fc5b377f9aecf5eb478',\n"
    if raw.count(after) != 1:
        raise ValueError('unique complete-read source pin required')
    restored = raw.replace(after, before, 1)
    if {'bytes': len(restored), 'sha256': hashlib.sha256(restored).hexdigest()} != {'bytes': 60375, 'sha256': '41b11eb33ec6f1219425a2e48227b05cceed27b031f1a00262a031a0efdce411'}:
        raise ValueError('complete predecessor G3 source differs')
    return restored


def source_before_frozen_file_reads(raw):
    """Restore only the exact reviewed source-reader pin before older controls."""
    if type(raw) is not bytes or {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()} != {'bytes': 60375, 'sha256': '41b11eb33ec6f1219425a2e48227b05cceed27b031f1a00262a031a0efdce411'}:
        raise ValueError('complete current G3 source differs')
    before = b"    'current_consumer_admission.py': '0bd6f7e878c97f112fdf4e76adb9848924c387aa0dbd991b688d71f9882e470e',\n"
    after = b"    'current_consumer_admission.py': '6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd',\n"
    if raw.count(after) != 1:
        raise ValueError('unique frozen-file reader source pin required')
    restored = raw.replace(after, before, 1)
    if {'bytes': len(restored), 'sha256': hashlib.sha256(restored).hexdigest()} != {'bytes': 60375, 'sha256': 'debb07086f04bec9b85467c056cb62b8e062a165dd7ccafb30241cfe1894cd7f'}:
        raise ValueError('complete original fresh-profile source differs')
    return restored



def source_before_digest_witnesses(name, raw):
    """Admit the complete digest successor and restore only its reviewed edits."""
    path = ROOT / 'authoring/current_source_digest_v1/source_inverse.py'
    namespace = {'__file__': str(path)}
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), namespace)
    return namespace['restore'](name, raw)


class Fixture:
    def __init__(self, root, workers=4):
        self.root = root
        self.runtime, self.run = root / 'runtime', root / 'run'
        self.runtime.mkdir()
        self.run.mkdir()
        self.area = root / 'compile-area'
        self.area.mkdir()
        self.baseline, self.generations = self.run / 'baseline', self.run / 'generations'
        self.baseline.mkdir()
        self.generations.mkdir()
        self.cold, self.nested = self.run / 'cold.json', self.run / 'nested.json'
        for path in (self.baseline / 'chain.json', self.generations / 'chain.json',
                     self.cold, self.nested):
            path.write_bytes(b'{"scope":"synthetic-source-control-only"}\n')
        original_path = self.runtime / g3.FRESH_PROFILE_BASE['path']
        original_path.parent.mkdir()
        original_path.write_bytes(ORIGINAL)
        self.named = self.runtime / g3.FRESH_PROFILE_NAMES[workers]
        self.recipe = g3.fresh_profile_recipe(ORIGINAL, workers)
        self.named.write_bytes(self.recipe)
        self.output = self.run / g3.FRESH_PROFILE_DOMAIN['relative_output_from_cold_parent']
        self.output.mkdir()
        (self.output / 'admission').mkdir()
        (self.output / 'admission/observation.json').write_bytes(b'{"scope":"source-control-only"}\n')
        self.candidate = self.output / g3.FRESH_PROFILE_DOMAIN['candidate_file']
        self.published = self.output / g3.FRESH_PROFILE_DOMAIN['profile_file']
        self.report_path = self.output / g3.FRESH_PROFILE_DOMAIN['report_file']
        self.profile = json.loads(ORIGINAL)
        self.profile['baseline'] = self.record(self.baseline / 'chain.json')
        self.profile['generations'] = self.record(self.generations / 'chain.json')
        self.profile['cold']['report'] = self.record(self.cold)
        self.profile['cold']['qualification'] = self.record(self.nested)
        self.candidate.write_bytes(g3.encoded_profile(self.profile))
        self.published.write_bytes(self.candidate.read_bytes())
        source_identity = {key: self.profile['source_' + key] for key in ('commit', 'tree')}
        self.authority = {
            'schema': 'hepta.runtime.current-service-compiler-custody.v2',
            'mode': g3.MODE, 'source_identity': source_identity,
            'source_manifest': {'synthetic.py': g3.pin(b'synthetic only')},
            'profile': self.record(self.named),
            'cold_compiler': {'image': {'path': str(self.run / 'not-an-image'),
                                      **self.profile['compiler']},
                              'admission': {'scope': 'synthetic-source-control-only'},
                              **self.profile['cold']},
            'baseline': self.profile['baseline'], 'generations': self.profile['generations'],
            'source_map': g3.pin(b'synthetic-source-map'),
            'driver_source_map': g3.pin(b'synthetic-driver-map'),
            'owners': {name: {'scope': 'synthetic'} for name in ('graph', 'frontend', 'object', 'linker')},
            'adapters': {'g3': self.record(ROOT / 'scripts/public_hia_service_g3.py')},
            'original_owned_process_budgets': dict(admission.BUDGETS),
            'owner_memory_bytes': 256 << 20, 'owner_stack_bytes': 8 << 20,
            'all_original_16_stages_160_calls_admitted': True,
            'whole_public_runtime_qualified': False, 'production_activated': False,
        }
        expected = copy.deepcopy(self.authority)
        expected['profile'] = self.record(self.candidate)
        self.report = {
            'schema': 'hepta.runtime.current-service-compiler-profile-author.v2',
            'status': 'COMPLETE_CURRENT_COLD_AND_G3_PROFILE_ADMITTED',
            'profile': self.record(self.published), 'source_identity': source_identity,
            'compiler_custody_inputs': expected, 'target_executed': False,
            'whole_public_runtime_qualified': False, 'production_activated': False,
        }
        self.write_report()

    @staticmethod
    def record(path):
        return {'path': str(path), **g3.pin(path.read_bytes())}

    def write_report(self):
        self.report_path.write_bytes(g3.encoded_profile(self.report))

    def write_profile(self):
        self.candidate.write_bytes(g3.encoded_profile(self.profile))
        self.published.write_bytes(self.candidate.read_bytes())
        self.report['profile'] = self.record(self.published)
        self.report['compiler_custody_inputs']['profile'] = self.record(self.candidate)
        self.write_report()

    def admit(self, **changes):
        values = dict(base=base, runtime=self.runtime, source=CORE, cold=self.cold,
                      area=self.area, named=self.named, raw=self.recipe,
                      baseline=self.baseline, generations=self.generations,
                      evidence_type=admission.EvidenceTree, selection=SELECTION)
        values.update(changes)
        return g3.AuthoredProfile(**values)

    def close_metadata(self, captured):
        return captured.admit_authority(self.authority, types.SimpleNamespace(selection=SELECTION))


@contextmanager
def fixture(workers=4):
    with tempfile.TemporaryDirectory() as temp:
        yield Fixture(Path(temp), workers)


class FreshProfileControls(unittest.TestCase):
    def test_two_named_recipes_have_complete_fixed_original_inverse(self):
        original = json.loads(ORIGINAL)
        for workers in (4, 1):
            with self.subTest(workers=workers):
                raw = g3.fresh_profile_recipe(ORIGINAL, workers)
                self.assertEqual(g3.restore_fresh_profile_recipe(raw), (ORIGINAL, workers))
                value = json.loads(raw)
                self.assertEqual({name: value[name] for name in original}, original)
                self.assertEqual(g3.selected_read_workers(value), workers)
                self.assertEqual(set(value) - set(original),
                                 {g3.FRESH_PROFILE_FIELD} | ({'evidence_read_workers'} if workers == 1 else set()))

    def test_every_original_field_and_representation_is_fixed(self):
        for key in json.loads(ORIGINAL):
            value = json.loads(ORIGINAL)
            value[key] = None
            with self.subTest(key=key), self.assertRaises(ValueError):
                g3.fresh_profile_recipe(g3.encoded_profile(value))
        for raw in (ORIGINAL + b'\n', bytearray(ORIGINAL), ORIGINAL[:-1]):
            with self.subTest(kind=type(raw)), self.assertRaises(ValueError):
                g3.fresh_profile_recipe(raw)

    def test_complete_domain_declaration_cannot_be_rebound(self):
        raw = g3.fresh_profile_recipe(ORIGINAL)
        for key in g3.FRESH_PROFILE_DOMAIN:
            value = json.loads(raw)
            value[g3.FRESH_PROFILE_FIELD][key] = None
            with self.subTest(key=key), self.assertRaises(ValueError):
                g3.restore_fresh_profile_recipe(g3.encoded_profile(value))
        value = json.loads(raw)
        value[g3.FRESH_PROFILE_FIELD]['native_qualification_transferred'] = 0
        with self.assertRaises(ValueError):
            g3.restore_fresh_profile_recipe(g3.encoded_profile(value))

    def test_recipe_rejects_unknown_duplicate_and_wrong_read_policy(self):
        raw = g3.fresh_profile_recipe(ORIGINAL)
        value = json.loads(raw)
        value['unknown'] = 0
        with self.assertRaises(ValueError):
            g3.restore_fresh_profile_recipe(g3.encoded_profile(value))
        duplicate = raw.replace(b'{\n', b'{\n  "source_capacity": 1048576,\n', 1)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            g3.restore_fresh_profile_recipe(duplicate)
        for workers in (True, False, 1.0, 0, 2, -1, '1', None, [], {}):
            with self.subTest(workers=workers), self.assertRaises(ValueError):
                g3.fresh_profile_recipe(ORIGINAL, workers)
        value = json.loads(raw)
        value['evidence_read_workers'] = 4
        with self.assertRaises(ValueError):
            g3.restore_fresh_profile_recipe(g3.encoded_profile(value))

    def test_recipe_author_writes_and_checks_both_complete_source_products(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in (author.SELF, author.CAPTURE, author.G3, g3.FRESH_PROFILE_BASE['path']):
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / name).read_bytes())
            before = (root / g3.FRESH_PROFILE_BASE['path']).read_bytes()
            report = author.generate(root, True)
            self.assertEqual(author.generate(root, False), report)
            self.assertEqual((root / g3.FRESH_PROFILE_BASE['path']).read_bytes(), before)
            self.assertEqual(set(report['outputs']), set(g3.FRESH_PROFILE_NAMES.values()))
            self.assertIs(report['native_qualification_transferred'], False)
            selected = root / g3.FRESH_PROFILE_NAMES[4]
            selected.write_bytes(selected.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'recipe differs'):
                author.generate(root, True)

    def test_original_reader_source_pin_cannot_be_substituted(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / author.CAPTURE
            target.parent.mkdir(parents=True)
            target.write_bytes((ROOT / author.CAPTURE).read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'original nine-field'):
                author.generate(root, True)

    def test_fresh_complete_metadata_and_original_nine_field_inventory(self):
        for workers in (4, 1):
            with fixture(workers) as item:
                before = item.named.read_bytes(), (item.runtime / g3.FRESH_PROFILE_BASE['path']).read_bytes()
                captured = item.admit()
                report = item.close_metadata(captured)
                self.assertEqual(captured.profile, item.profile)
                self.assertEqual(report['author_files'].keys(), captured.tree.files.keys())
                for name, row in captured.tree.files.items():
                    self.assertEqual(row[0], SELECTION.signature((item.output / name).lstat()))
                    self.assertEqual(len(row[0]), 9)
                self.assertIs(report['native_qualification_transferred'], False)
                self.assertEqual(before, (item.named.read_bytes(),
                                         (item.runtime / g3.FRESH_PROFILE_BASE['path']).read_bytes()))

    def test_every_immutable_actual_profile_field_stays_fixed(self):
        original = json.loads(ORIGINAL)
        for key in set(original) - {'baseline', 'generations', 'cold'}:
            with self.subTest(key=key), fixture() as item:
                item.profile[key] = None
                item.write_profile()
                with self.assertRaisesRegex(ValueError, 'immutable compiler'):
                    item.admit()
        for key, value in (('wall_seconds', 181), ('cleanup_seconds', 4)):
            with self.subTest(key=key), fixture() as item:
                item.profile['cold']['budgets'][key] = value
                item.write_profile()
                with self.assertRaisesRegex(ValueError, 'immutable compiler'):
                    item.admit()
        with fixture() as item:
            item.profile['compiler']['bytes'] = float(item.profile['compiler']['bytes'])
            item.write_profile()
            with self.assertRaisesRegex(ValueError, 'immutable compiler'):
                item.admit()

    def test_all_four_dynamic_records_keep_exact_schema_and_types(self):
        for name in ('baseline', 'generations', 'report', 'qualification'):
            for field, value in (('bytes', True), ('bytes', 1.0), ('bytes', 0),
                                 ('sha256', 'x' * 64), ('path', 'relative.json'), ('extra', 1)):
                with self.subTest(name=name, field=field), fixture() as item:
                    row = item.profile[name] if name in ('baseline', 'generations') else item.profile['cold'][name]
                    row[field] = value
                    item.write_profile()
                    with self.assertRaisesRegex(ValueError, 'producer record'):
                        item.admit()

    def test_old_or_other_producer_paths_are_not_fresh_inputs(self):
        for name in ('baseline', 'generations', 'report'):
            with self.subTest(name=name), fixture() as item:
                original = json.loads(ORIGINAL)
                if name == 'report':
                    item.profile['cold'][name] = original['cold'][name]
                else:
                    item.profile[name] = original[name]
                item.write_profile()
                with self.assertRaisesRegex(ValueError, 'another cold or complete G3'):
                    item.admit()

    def test_candidate_and_published_profile_must_be_identical(self):
        with fixture() as item:
            item.candidate.write_bytes(item.candidate.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'admitted candidate'):
                item.admit()

    def test_author_receipt_exact_keys_status_and_false_claims(self):
        changes = [(key, None) for key in ('schema', 'status', 'profile')]
        changes += [(key, 0) for key in ('target_executed', 'whole_public_runtime_qualified', 'production_activated')]
        changes += [('unknown', 1)]
        for key, value in changes:
            with self.subTest(key=key), fixture() as item:
                item.report[key] = value
                item.write_report()
                with self.assertRaisesRegex(ValueError, 'original profile author receipt'):
                    item.admit()
        with fixture() as item:
            del item.report['compiler_custody_inputs']
            item.write_report()
            with self.assertRaises(ValueError):
                item.admit()

    def test_full_original_authority_relation_rejects_each_mismatch(self):
        with fixture() as item:
            captured = item.admit()
            for key in item.authority:
                changed = copy.deepcopy(item.authority)
                changed[key] = {'changed': True}
                with self.subTest(key=key), self.assertRaises((ValueError, KeyError)):
                    captured.admit_authority(changed, types.SimpleNamespace(selection=SELECTION))
            different = types.SimpleNamespace(selection=types.SimpleNamespace())
            with self.assertRaisesRegex(ValueError, 'another original physical reader'):
                captured.admit_authority(item.authority, different)

    def test_author_source_identity_and_complete_receipt_cannot_be_rebound(self):
        for key in ('source_identity', 'compiler_custody_inputs'):
            with self.subTest(key=key), fixture() as item:
                item.report[key] = {'changed': True}
                item.write_report()
                captured = item.admit()
                with self.assertRaisesRegex(ValueError, 'complete current compiler authority'):
                    item.close_metadata(captured)

    def test_complete_byte_and_physical_changes_after_capture_are_rejected(self):
        for mutation in ('same-size-bytes', 'new-inode', 'mode', 'mtime', 'hardlink'):
            with self.subTest(mutation=mutation), fixture() as item:
                captured = item.admit()
                path = item.output / 'admission/observation.json'
                raw = path.read_bytes()
                if mutation == 'same-size-bytes':
                    path.write_bytes(raw.replace(b'source', b'SOURCE'))
                elif mutation == 'new-inode':
                    replacement = path.with_name('replacement')
                    replacement.write_bytes(raw)
                    replacement.replace(path)
                elif mutation == 'mode':
                    path.chmod(0o644 if path.stat().st_mode & 0o777 == 0o600 else 0o600)
                elif mutation == 'mtime':
                    stamp = path.stat()
                    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 1))
                else:
                    os.link(path, item.root / 'second-link')
                with self.assertRaises(ValueError):
                    captured.recheck()

    def test_complete_file_inventory_is_retained_and_empty_directories_stay_allowed(self):
        with fixture() as item:
            captured = item.admit()
            (item.output / 'ordinary-empty-directory').mkdir()
            captured.recheck()
            extra = item.output / 'extra.json'
            extra.write_bytes(b'{}\n')
            with self.assertRaisesRegex(ValueError, 'inventory changed'):
                captured.recheck()
        with fixture() as item:
            captured = item.admit()
            (item.output / 'admission/observation.json').unlink()
            with self.assertRaisesRegex(ValueError, 'inventory changed'):
                captured.recheck()

    def test_symlink_fifo_and_hardlink_are_not_admitted_author_products(self):
        for kind in ('symlink', 'fifo', 'hardlink'):
            with self.subTest(kind=kind), fixture() as item:
                path = item.output / 'nonordinary'
                if kind == 'symlink':
                    path.symlink_to(item.candidate)
                elif kind == 'fifo':
                    os.mkfifo(path)
                else:
                    os.link(item.candidate, path)
                with self.assertRaises(ValueError):
                    item.admit()

    def test_named_domain_and_disjoint_author_product_roots_are_required(self):
        with fixture() as item:
            with self.assertRaisesRegex(ValueError, 'explicit named source domain'):
                item.admit(named=item.runtime / g3.FRESH_PROFILE_BASE['path'])
            with self.assertRaisesRegex(ValueError, 'separate from sources and producers'):
                item.admit(area=item.output)
            with self.assertRaisesRegex(ValueError, 'separate from sources and producers'):
                item.admit(baseline=item.output)
            with self.assertRaisesRegex(ValueError, 'separate from sources and producers'):
                item.admit(source=item.output)

    def test_original_reader_inventory_and_admitted_metadata_cannot_be_rebound(self):
        for mutation in ('reader', 'inventory', 'profile', 'report', 'physical-type'):
            with self.subTest(mutation=mutation), fixture() as item:
                captured = item.admit()
                if mutation == 'reader':
                    captured.tree.selection = types.SimpleNamespace()
                elif mutation == 'inventory':
                    captured.tree.files = {}
                elif mutation == 'profile':
                    captured.profile['source_commit'] = '0' * 40
                elif mutation == 'report':
                    captured.report['target_executed'] = True
                else:
                    name = next(iter(captured.tree.files))
                    identity, size, digest = captured.tree.files[name]
                    captured.tree.files[name] = (tuple(float(x) for x in identity), size, digest)
                with self.assertRaises(ValueError):
                    captured.recheck()

    def test_source_recipe_and_complete_predecessor_remain_in_custody(self):
        for selected in ('named', 'original'):
            with self.subTest(selected=selected), fixture() as item:
                captured = item.admit()
                path = item.named if selected == 'named' else item.runtime / g3.FRESH_PROFILE_BASE['path']
                replacement = path.with_suffix('.replacement')
                replacement.write_bytes(path.read_bytes())
                replacement.replace(path)
                with self.assertRaises(ValueError):
                    captured.recheck()

    def test_same_child_object_cannot_move_to_another_real_regular_file(self):
        for role in ('named', 'original', 'candidate_file', 'profile_file', 'report_file'):
            with self.subTest(role=role), fixture() as item:
                captured = item.admit()
                item.close_metadata(captured)
                child = getattr(captured, role)
                initial_path, initial_raw = child.path, child.raw
                replacement = item.root / ('independent-' + role + '.json')
                replacement.write_bytes(b'{"scope":"not-an-author-receipt"}\n'
                                        if role == 'report_file' else initial_raw)
                other = g3.FreshProfileFile(replacement, base.read_regular)
                for field in ('path', 'identity', 'pin', 'raw', 'read'):
                    setattr(child, field, getattr(other, field))
                self.assertIs(getattr(captured, role), child)
                self.assertEqual(initial_path.read_bytes(), initial_raw)
                with self.assertRaisesRegex(ValueError, 'file reader fields were rebound'):
                    captured.recheck()
                with self.assertRaisesRegex(ValueError, 'file reader fields were rebound'):
                    item.close_metadata(captured)

    def test_each_child_reader_field_keeps_its_exact_initial_binding(self):
        for role in ('named', 'original', 'candidate_file', 'profile_file', 'report_file'):
            for field in ('path', 'identity', 'pin', 'raw', 'read', 'mutable-raw', 'numeric-identity'):
                with self.subTest(role=role, field=field), fixture() as item:
                    captured = item.admit()
                    child = getattr(captured, role)
                    if field == 'path':
                        child.path = Path(str(child.path))
                    elif field == 'identity':
                        child.identity = tuple(list(child.identity))
                    elif field == 'pin':
                        child.pin = dict(child.pin)
                    elif field == 'raw':
                        child.raw = bytes(bytearray(child.raw))
                    elif field == 'read':
                        old_read = child.read
                        child.read = lambda path: old_read(path)
                    elif field == 'mutable-raw':
                        child.raw = bytearray(child.raw)
                    else:
                        child.identity = tuple(float(value) for value in child.identity)
                    with self.assertRaisesRegex(ValueError, 'file reader fields were rebound'):
                        captured.recheck()

    def test_in_place_child_digest_mutations_do_not_change_the_initial_witness(self):
        for role in ('named', 'original', 'candidate_file', 'profile_file', 'report_file'):
            for mutation in ('size', 'equal-float-size', 'boolean-size', 'digest', 'extra'):
                with self.subTest(role=role, mutation=mutation), fixture() as item:
                    captured = item.admit()
                    child = getattr(captured, role)
                    if mutation == 'size':
                        child.pin['bytes'] += 1
                    elif mutation == 'equal-float-size':
                        child.pin['bytes'] = float(child.pin['bytes'])
                    elif mutation == 'boolean-size':
                        child.pin['bytes'] = True
                    elif mutation == 'digest':
                        child.pin['sha256'] = '0' * 64
                    else:
                        child.pin['extra'] = 0
                    with self.assertRaisesRegex(ValueError, 'file reader fields were rebound'):
                        captured.recheck()

    def test_every_child_recheck_still_reads_the_complete_initial_file(self):
        with fixture() as item:
            reads = []
            def read(path):
                raw = base.read_regular(path)
                reads.append((path, raw))
                return raw
            captured = item.admit(base=types.SimpleNamespace(read_regular=read))
            expected = [(child.path, child.raw) for child in
                        (captured.named, captured.original, captured.candidate_file,
                         captured.profile_file, captured.report_file)]
            reads.clear()
            captured.recheck()
            self.assertEqual(reads, expected)
            self.assertEqual(len(expected), 5)

    def test_full_predecessor_g3_source_inverse_preserves_every_old_check(self):
        text = source_before_frozen_file_reads(source_before_complete_read_pools(source_before_digest_witnesses('scripts/public_hia_service_g3.py', (ROOT / 'scripts/public_hia_service_g3.py').read_bytes()))).decode()
        start = text.index("FRESH_PROFILE_FIELD = 'external_profile_author'\n")
        end = text.index('def selected_read_workers(profile):\n', start)
        text = text[:start] + text[end:]
        additions = [
            "            if FRESH_PROFILE_FIELD in self.profile:\n"
            "                from experiments.hia_compiler_modules_v5_workspace import owner_selection as profile_selection\n"
            "                self.profile_author = AuthoredProfile(base, self.runtime, self.hepta, self.cold, self.area,\n"
            "                    self.profile_path, self.profile_raw, self.baseline, self.generations,\n"
            "                    self.admission.EvidenceTree, profile_selection)\n"
            "                self.retained.append(self.profile_author)\n"
            "                self.profile = self.profile_author.profile\n",
            "            if hasattr(self, 'profile_author'):\n"
            "                self.authority['external_profile_author'] = self.profile_author.admit_authority(\n"
            "                    self.authority, self.context)\n",
        ]
        for addition in additions:
            self.assertEqual(text.count(addition), 1)
            text = text.replace(addition, '', 1)
        raw = text.encode()
        self.assertEqual(len(raw), 46920)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         '97f0bda34f5cfcb79a2b8b896328933540eeefd5d99ca62c9e16c3d943a58b26')


    def test_complete_frozen_file_read_pin_inverse_restores_original_source(self):
        raw = source_before_complete_read_pools(source_before_digest_witnesses('scripts/public_hia_service_g3.py', (ROOT / 'scripts/public_hia_service_g3.py').read_bytes()))
        restored = source_before_frozen_file_reads(raw)
        self.assertEqual(len(restored), 60375)
        self.assertEqual(hashlib.sha256(restored).hexdigest(), 'debb07086f04bec9b85467c056cb62b8e062a165dd7ccafb30241cfe1894cd7f')
        self.assertEqual(restored.replace(b"    'current_consumer_admission.py': '0bd6f7e878c97f112fdf4e76adb9848924c387aa0dbd991b688d71f9882e470e',\n", b"    'current_consumer_admission.py': '6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd',\n", 1), raw)

    def test_frozen_file_read_source_inverse_rejects_foreign_or_mutable_bytes(self):
        raw = source_before_complete_read_pools(source_before_digest_witnesses('scripts/public_hia_service_g3.py', (ROOT / 'scripts/public_hia_service_g3.py').read_bytes()))
        candidates = (raw + b'\n', bytearray(raw),
                      raw.replace(b"    'current_consumer_admission.py': '6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd',\n", b"    'current_consumer_admission.py': '0bd6f7e878c97f112fdf4e76adb9848924c387aa0dbd991b688d71f9882e470e',\n", 1),
                      raw.replace(b"    'current_consumer_admission.py': '6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd',\n", b'', 1),
                      raw.replace(b"    'current_consumer_admission.py': '6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd',\n", b"    'current_consumer_admission.py': '6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd',\n" * 2, 1))
        for candidate in candidates:
            with self.subTest(kind=type(candidate).__name__, size=len(candidate)):
                with self.assertRaises(ValueError):
                    source_before_frozen_file_reads(candidate)



if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hepta', type=Path, required=True)
    args = parser.parse_args()
    CORE = args.hepta.resolve(strict=True)
    SELECTION = load('_fresh_domain_original_owner_selection',
                     CORE / 'experiments/hia_compiler_modules_v5_workspace/owner_selection.py')
    if sys.flags.isolated != 1 or not sys.dont_write_bytecode or sys.flags.optimize:
        raise SystemExit('isolated nonoptimized bytecode-free source controls required')
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(FreshProfileControls))
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses:
        raise SystemExit('all fresh external-author source controls must execute')
    raise SystemExit(0 if result.wasSuccessful() else 1)
