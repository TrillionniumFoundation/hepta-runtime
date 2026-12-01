"""Check the actual read repair against the complete unchanged graph sources."""
from pathlib import Path
import ast
import hashlib
import importlib.util
import json
import os
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
ADMISSION = 'scripts/hia_combined259_admission.py'
ORIGINAL = 'authoring/runtime_combined259_admission_v2/original_admission.py'
DELTA = 'authoring/runtime_read_fallback_v1/DELTA.json'
SSH = 'scripts/runtime_mcp_task_ssh.S'
SPEC = importlib.util.spec_from_file_location('combined259_repaired_source', ROOT / ADMISSION)
reader = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reader)


class CompleteReadSourceGeneration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile_raw = (ROOT / reader.PROFILE).read_bytes()
        if len(cls.profile_raw) != reader.PROFILE_BYTES or hashlib.sha256(cls.profile_raw).hexdigest() != reader.PROFILE_SHA256:
            raise ValueError('fixed original graph changed')
        cls.profile = json.loads(cls.profile_raw)
        cls.names = [*cls.profile['source_inputs'], DELTA]
        cls.original = (ROOT / ORIGINAL).read_bytes()
        if len(cls.original) != 30657 or hashlib.sha256(cls.original).hexdigest() != 'fb7547b9cc71dd1b9c2b809f6e6e69a2feac9e4c3e13aef58d976feb839786bf':
            raise ValueError('complete original admission reader changed')
        cls.original_source = (ROOT / SSH).read_bytes()

    def setUp(self):
        self.owner = tempfile.TemporaryDirectory(prefix='combined259-source-generation-')
        self.root = Path(self.owner.name)
        for name in self.names:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
            target.chmod(0o644)

    def tearDown(self):
        self.owner.cleanup()

    def admit(self):
        return reader.admit_source_generation(self.root, self.profile)

    def test_original_regression_and_complete_current_inverse(self):
        with self.assertRaisesRegex(ValueError, 'complete artifact identity differs'):
            reader.pinned(self.root / SSH, self.profile['source_inputs'][SSH])
        receipt = self.admit()
        self.assertEqual(receipt['source_input_count'], len(self.profile['source_inputs']))
        self.assertEqual(receipt['changed_graph_inputs'], [SSH])
        self.assertTrue(receipt['complete_original_source_inverse'])
        self.assertTrue(receipt['all_other_graph_inputs_unchanged'])
        self.assertFalse(receipt['original_graph_authority_changed'])
        self.assertFalse(receipt['native_execution_inferred'])
        self.assertEqual(receipt['current_source'], reader.pin(self.original_source))

    def test_new_source_byte_change_refused(self):
        path = self.root / SSH
        path.write_bytes(path.read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'complete artifact identity differs'):
            self.admit()

    def test_original_source_byte_change_refused(self):
        name = next(name for name in self.profile['source_inputs'] if name != SSH)
        path = self.root / name
        path.write_bytes(path.read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'complete artifact identity differs'):
            self.admit()

    def test_original_source_removal_refused(self):
        name = next(name for name in self.profile['source_inputs'] if name != SSH)
        (self.root / name).unlink()
        with self.assertRaises(FileNotFoundError):
            self.admit()

    def test_fixed_delta_mutation_refused(self):
        path = self.root / DELTA
        path.write_bytes(path.read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'complete artifact identity differs'):
            self.admit()

    def test_graph_preimage_cannot_be_replaced_by_current_source(self):
        profile = json.loads(self.profile_raw)
        delta = json.loads((ROOT / DELTA).read_bytes())
        profile['source_inputs'][SSH] = {k: delta['products'][0]['output'][k] for k in ('bytes', 'sha256', 'git_blob')}
        with self.assertRaisesRegex(ValueError, 'does not descend from the original graph'):
            reader.admit_source_generation(self.root, profile)

    def test_old_source_is_not_relabeled_as_the_new_repair(self):
        delta = json.loads((ROOT / DELTA).read_bytes())
        text = self.original_source.decode()
        for row in reversed(delta['products'][0]['edits']):
            at = row['offset']
            self.assertEqual(text[at:at + len(row['after'])], row['after'])
            text = text[:at] + row['before'] + text[at + len(row['after']):]
        (self.root / SSH).write_text(text)
        reader.pinned(self.root / SSH, self.profile['source_inputs'][SSH])
        with self.assertRaisesRegex(ValueError, 'complete artifact identity differs'):
            self.admit()

    def test_source_mode_refused(self):
        (self.root / SSH).chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'unique regular source mode'):
            self.admit()

    def test_source_symbolic_link_refused(self):
        path = self.root / SSH
        held = self.root / 'held-source'
        path.rename(held)
        path.symlink_to(held)
        with self.assertRaisesRegex(ValueError, 'graph artifact symlink'):
            self.admit()

    def test_source_hard_link_refused(self):
        os.link(self.root / SSH, self.root / 'second-source-link')
        with self.assertRaisesRegex(ValueError, 'unique regular source mode'):
            self.admit()

    def test_every_other_original_reader_function_is_unchanged(self):
        functions = lambda raw: {node.name: ast.dump(node, include_attributes=False)
            for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef)}
        original, current = functions(self.original), functions((ROOT / ADMISSION).read_bytes())
        self.assertEqual(set(current), set(original) | {'admit_source_generation'})
        for name, body in original.items():
            if name != 'admit_build':
                self.assertEqual(current[name], body, name)

    def test_complete_original_admission_body_has_exact_inverse(self):
        current = (ROOT / ADMISSION).read_text()
        marker = '\ndef admit_source_generation(root, profile):\n'
        end = '\ndef admit_build(source, manifest):\n'
        self.assertEqual(current.count(marker), 1)
        self.assertEqual(current.count(end), 1)
        begin = current.index(marker)
        finish = current.index(end, begin)
        current = current[:begin] + current[finish:]
        changes = [
            ('    source_generation = admit_source_generation(root, profile)\n',
             "    for name, identity in profile['source_inputs'].items():\n        pinned(root / name, identity)\n"),
            ("    require(admit_source_generation(root, profile) == source_generation,\n            'read repair source generation changed during graph admission')\n", ''),
            ('                   source_generation=source_generation,\n', ''),
        ]
        for after, before in changes:
            self.assertEqual(current.count(after), 1)
            current = current.replace(after, before, 1)
        self.assertEqual(current.encode(), self.original)

    def test_observer_recipe_changes_only_current_reader_identity(self):
        folder = ROOT / 'authoring/runtime_combined259_admission_v2'
        original_raw = (folder / 'original_observer_recipe.json').read_bytes()
        self.assertEqual(len(original_raw), 20581)
        self.assertEqual(hashlib.sha256(original_raw).hexdigest(),
                         '57ef62f7ea53cf1ea23dd3d181d20329c392e416f2cad85cf8c64a54b66da373')
        current_raw = (ROOT / 'authoring/runtime_combined259_qualification_v2/RECIPE.json').read_bytes()
        original, current = json.loads(original_raw), json.loads(current_raw)
        authority = current['generation_admission_authority']
        self.assertEqual(authority['path'], ADMISSION)
        self.assertEqual(reader.pin((ROOT / ADMISSION).read_bytes()),
                         {k: authority[k] for k in ('bytes', 'sha256')})
        recovered = dict(authority, bytes=original['generation_admission_authority']['bytes'],
                         sha256=original['generation_admission_authority']['sha256'])
        self.assertEqual(recovered, original['generation_admission_authority'])
        before = json.dumps(authority, indent=2).replace('\n', '\n  ').encode()
        after = json.dumps(recovered, indent=2).replace('\n', '\n  ').encode()
        self.assertEqual(current_raw.count(before), 1)
        self.assertEqual(current_raw.replace(before, after, 1), original_raw)

    def test_observer_author_keeps_every_original_function(self):
        original = (ROOT / 'authoring/runtime_combined259_admission_v2/original_observer_author.py').read_bytes()
        self.assertEqual(len(original), 6503)
        self.assertEqual(hashlib.sha256(original).hexdigest(),
                         '3fd6fa602a3d32db9c3462b35b9c12470c008bb413717579d77d6301f27fc5b6')
        current = (ROOT / 'authoring/runtime_combined259_qualification_v2/author.py').read_bytes()
        functions = lambda raw: [ast.dump(node, include_attributes=False)
            for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef)]
        self.assertEqual(functions(current), functions(original))
        raw = (ROOT / 'authoring/runtime_combined259_qualification_v2/RECIPE.json').read_bytes()
        replaced = current.replace(('RECIPE_BYTES = ' + str(len(raw))).encode(), b'RECIPE_BYTES = 20581', 1)
        replaced = replaced.replace(hashlib.sha256(raw).hexdigest().encode(),
                                    b'57ef62f7ea53cf1ea23dd3d181d20329c392e416f2cad85cf8c64a54b66da373', 1)
        self.assertEqual(replaced, original)

    def test_business_driver_changes_only_admission_source_identity(self):
        original = (ROOT / 'authoring/runtime_combined259_admission_v2/original_business_driver.py').read_bytes()
        self.assertEqual(len(original), 17041)
        self.assertEqual(hashlib.sha256(original).hexdigest(),
                         '354edad0b1b1d02ed515ef7b410ba1ef68d21083fa14cd28b27c29770d5f9334')
        current = (ROOT / 'scripts/qualify_hia_combined259_business_v2.py').read_bytes()
        admission = (ROOT / ADMISSION).read_bytes()
        replaced = current.replace(('ADMISSION_BYTES = ' + str(len(admission))).encode(),
                                   b'ADMISSION_BYTES = 30657', 1)
        replaced = replaced.replace(hashlib.sha256(admission).hexdigest().encode(),
                                    b'fb7547b9cc71dd1b9c2b809f6e6e69a2feac9e4c3e13aef58d976feb839786bf', 1)
        self.assertEqual(replaced, original)


    def test_health_driver_changes_only_business_source_identity(self):
        folder = ROOT / 'authoring/runtime_combined259_admission_v2'
        original = (folder / 'original_health_driver.py').read_bytes()
        self.assertEqual(len(original), 18226)
        self.assertEqual(hashlib.sha256(original).hexdigest(),
                         '454cf4e6488af23e0f3e726ab1f840714937345b211b77c648282619bf91ddcf')
        current = (ROOT / 'scripts/qualify_hia_combined259_health_v1.py').read_bytes()
        business = (ROOT / 'scripts/qualify_hia_combined259_business_v2.py').read_bytes()
        old = b'354edad0b1b1d02ed515ef7b410ba1ef68d21083fa14cd28b27c29770d5f9334'
        new = hashlib.sha256(business).hexdigest().encode()
        self.assertNotEqual(new, old)
        self.assertEqual(original.count(old), 1)
        self.assertEqual(current.count(new), 1)
        self.assertEqual(current.replace(new, old, 1), original)
        support = {'__file__': str(ROOT / 'scripts/qualify_hia_combined259_health_v1.py')}
        exec(compile(current, support['__file__'], 'exec'), support)
        self.assertEqual(support['DRIVER_PIN'], reader.pin(business))

    def test_health_author_changes_only_health_driver_source_identity(self):
        folder = ROOT / 'authoring/runtime_combined259_admission_v2'
        original = (folder / 'original_health_author.py').read_bytes()
        self.assertEqual(len(original), 9906)
        self.assertEqual(hashlib.sha256(original).hexdigest(),
                         '20af9b0ab57ddd64cec0bdf0f7fd520d8c195b79e2249bdbdc15ea838378c6b9')
        current = (ROOT / 'authoring/runtime_combined259_health_v1/author.py').read_bytes()
        driver = (ROOT / 'scripts/qualify_hia_combined259_health_v1.py').read_bytes()
        old = b'454cf4e6488af23e0f3e726ab1f840714937345b211b77c648282619bf91ddcf'
        new = hashlib.sha256(driver).hexdigest().encode()
        self.assertNotEqual(new, old)
        self.assertEqual(original.count(old), 1)
        self.assertEqual(current.count(new), 1)
        self.assertEqual(current.replace(new, old, 1), original)
        support = {'__file__': str(ROOT / 'authoring/runtime_combined259_health_v1/author.py')}
        exec(compile(current, support['__file__'], 'exec'), support)
        self.assertEqual(support['DRIVER_PIN'], reader.pin(driver))


if __name__ == '__main__':
    unittest.main(verbosity=2)
