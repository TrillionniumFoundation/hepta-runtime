"""Reject Session source substitution and contamination by current imports."""
from pathlib import Path
import hashlib
import importlib.util
import json
import shutil
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'scripts'))
import hia_native_session_recipe as recipe


def load_copy(path):
    spec = importlib.util.spec_from_file_location('_original_session_recipe_control', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class OriginalSessionRecipeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='hia-session-recipe-control-')
        self.root = Path(self.temporary.name)
        (self.root / 'scripts').mkdir()
        helper = self.root / 'scripts/hia_native_session_recipe.py'
        helper.write_bytes((ROOT / 'scripts/hia_native_session_recipe.py').read_bytes())
        self.source = self.root / recipe.RELATIVE
        shutil.copytree(recipe.root(), self.source)
        self.module = load_copy(helper)
        self.expected = recipe.receipt()
        self.assertEqual(self.module.receipt(), self.expected)

    def tearDown(self):
        self.temporary.cleanup()

    def test_every_original_file_is_physically_bound(self):
        self.assertEqual(len(self.expected['files']), 22)
        for name in self.expected['files']:
            with self.subTest(source=name):
                path = self.source / name
                original = path.read_bytes()
                try:
                    path.write_bytes(original + b'\n')
                    with self.assertRaisesRegex(ValueError, 'source bytes changed'):
                        self.module.receipt()
                finally:
                    path.write_bytes(original)
        self.assertEqual(self.module.receipt(), self.expected)

    def test_rehashed_file_and_inventory_cannot_replace_original(self):
        path = self.source / 'native/composition_packer.hepta'
        changed = path.read_bytes() + b'\n'
        path.write_bytes(changed)
        inventory = self.source / 'SOURCE.json'
        document = json.loads(inventory.read_bytes())
        document['files']['native/composition_packer.hepta'] = {
            'bytes': len(changed), 'sha256': hashlib.sha256(changed).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(changed)).encode() + b'\0' + changed).hexdigest()}
        inventory.write_text(json.dumps(document, sort_keys=True, indent=2) + '\n')
        with self.assertRaisesRegex(ValueError, 'inventory bytes changed'):
            self.module.receipt()

    def test_extra_and_missing_physical_files_are_rejected(self):
        extra = self.source / 'new-current-packer.py'
        extra.write_bytes(b'')
        with self.assertRaisesRegex(ValueError, 'file inventory changed'):
            self.module.receipt()
        extra.unlink()
        (self.source / 'scripts/hia_native_scope_qualification.py').unlink()
        with self.assertRaisesRegex(ValueError, 'file inventory changed'):
            self.module.receipt()

    def test_file_directory_and_inventory_symlinks_are_rejected(self):
        for name in ('SOURCE.json', 'native/composition_packer.hepta', 'scripts'):
            with self.subTest(source=name):
                path = self.source / name
                preserved = self.root / ('preserved-' + path.name)
                path.rename(preserved)
                try:
                    path.symlink_to(preserved, target_is_directory=preserved.is_dir())
                    with self.assertRaises(ValueError):
                        self.module.receipt()
                finally:
                    path.unlink()
                    preserved.rename(path)
        self.assertEqual(self.module.receipt(), self.expected)

    def test_root_symlink_is_rejected(self):
        preserved = self.root / 'preserved-source'
        self.source.rename(preserved)
        self.source.symlink_to(preserved, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'physical directory'):
            self.module.receipt()

    def test_child_import_graph_ignores_parent_and_current_poisoning(self):
        names = (*recipe.MODULES.values(), 'hia_native_scope_qualification')
        old = {name: sys.modules.get(name) for name in names}
        path_before = list(sys.path)
        report = {'modules': {'session_workdir': {'manifest': 'build/session/bundle.json'}},
                  'compiler_checkout': '/preserved/compiler'}
        expected_packer = self.root / 'native/composition_packer.hepta'
        expected_packer.parent.mkdir()
        expected_packer.write_bytes(b'current product packer remains current\n')
        poison = self.root / 'scripts/hia_native_scope_qualification.py'
        poison.write_text('raise AssertionError("current imports must not enter the original recipe")\n')
        try:
            for name in names:
                poisoned = types.ModuleType(name)
                poisoned.SOURCE = 'wrong-current-or-parent-source'
                sys.modules[name] = poisoned
            actual = self.module.test_commands(self.root, self.root, report)
            self.assertEqual(set(actual), set(recipe.TESTS))
            for name, command in actual.items():
                self.assertEqual(command[:4], [sys.executable, '-I', '-B',
                    str(self.source / 'tests/hia_native' / name)])
                self.assertIn(str(self.root / 'build/session/bundle.json'), command)
            evidence = actual['test_session_evidence.py']
            self.assertEqual(evidence[evidence.index('--runtime') + 1], str(self.source))
            self.assertEqual(evidence[evidence.index('--reference') + 1], str(self.source))
            self.assertEqual(sys.path, path_before)
            for name in names:
                self.assertEqual(sys.modules[name].SOURCE, 'wrong-current-or-parent-source')
            self.assertEqual(expected_packer.read_bytes(), b'current product packer remains current\n')
            self.assertEqual(self.module.receipt(), self.expected)
        finally:
            for name, module in old.items():
                if module is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = module

    def test_environment_projection_is_local_and_exact(self):
        original = {'HIA_REFERENCE_RUNTIME': '/current', 'HIA_RUNTIME_REPO': '/current',
                    'PATH': '/unchanged', 'QUALIFIED_MARKER': 'retained'}
        result = self.module.environment(original)
        self.assertEqual(original['HIA_REFERENCE_RUNTIME'], '/current')
        self.assertEqual(result, {**original, 'HIA_REFERENCE_RUNTIME': str(self.source),
                                 'HIA_RUNTIME_REPO': str(self.source)})

    def test_other_source_receipt_and_undeclared_child_action_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'another current source root'):
            self.module.test_commands(ROOT, self.root, {})
        with self.assertRaisesRegex(ValueError, 'registered Session recipe source differs'):
            self.module.qualification_evidence(self.root, self.root, {}, None)
        with self.assertRaisesRegex(RuntimeError, 'undeclared original Session recipe request'):
            self.module._request(dict(operation='call', module='qualification', name='main',
                                      args=(), kwargs={}))


if __name__ == '__main__':
    unittest.main()
