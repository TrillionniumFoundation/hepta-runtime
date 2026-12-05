"""Neutral complete-file controls; never execute a compiler, linker or parent."""
from hashlib import sha256
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'tools/qualify_hia_installed_workspace_toolchain.py'
spec = importlib.util.spec_from_file_location('workspace_toolchain_control_subject', SOURCE)
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)


class InstalledPairControls(unittest.TestCase):
    def fixture(self, directory):
        root = Path(directory)
        generated = root / 'generated'
        installed = root / 'installed'
        generated.mkdir(mode=0o700)
        installed.mkdir(mode=0o700)
        # These nonexecuted 64-byte files are ordinary admission fixtures.
        # They are not a complete ELF, package, parent or compiler capability.
        raw = b'\x7fELF\x02\x01\x01' + bytes(56)
        for name, suffix in (('hia-workspace-compile', b'c'),
                             ('hia-elf-link-direct-shared', b'l')):
            for base, mode in ((generated, 0o700), (installed, 0o500)):
                path = base / name
                path.write_bytes(raw + suffix)
                path.chmod(mode)
        class Neutral:
            setups = 0
            @classmethod
            def setUpClass(cls):
                cls.setups += 1
                cls.executable = generated / 'hia-workspace-compile'
                cls.shared_executable = generated / 'hia-elf-link-direct-shared'
        return Neutral, generated, installed

    def test_mismatched_installed_shared_linker_is_refused_before_binding(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            linker = installed / 'hia-elf-link-direct-shared'
            linker.chmod(0o600)
            linker.write_bytes(linker.read_bytes()[:-1] + b'X')
            linker.chmod(0o500)
            rows = []
            q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', q.Captures(), rows)
            with self.assertRaisesRegex(ValueError, 'differs from installed'):
                cls.setUpClass()
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(cls.shared_executable, generated / 'hia-elf-link-direct-shared')
            self.assertEqual(rows, [])

    def test_complete_pair_selects_both_installed_paths_after_one_original_setup(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            captures, rows = q.Captures(), []
            original = q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', captures, rows)
            with patch.object(q.subprocess, 'Popen', side_effect=AssertionError('no native fixture execution')), \
                 patch.object(q.subprocess, 'run', side_effect=AssertionError('no native fixture execution')):
                cls.setUpClass()
            self.assertEqual(cls.setups, 1)
            self.assertEqual(cls.executable, installed / 'hia-workspace-compile')
            self.assertEqual(cls.shared_executable, installed / 'hia-elf-link-direct-shared')
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['installed_depot'], str(installed))
            self.assertEqual([x['attribute'] for x in rows[0]['tools']], ['executable', 'shared_executable'])
            for row, (_, member) in zip(rows[0]['tools'], q.INSTALLED_TOOLS):
                self.assertEqual(row['installed'], str(installed / member))
                self.assertEqual(row['normal_generated'], str(generated / member))
                self.assertEqual(row['image']['sha256'], sha256((installed / member).read_bytes()).hexdigest())
            captures.unchanged()
            cls.setUpClass = original

    def test_wrong_compiler_bytes_do_not_switch_either_path(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            path = installed / 'hia-workspace-compile'
            path.chmod(0o600)
            path.write_bytes(path.read_bytes()[:-1] + b'X')
            path.chmod(0o500)
            rows = []
            q.bind_pipeline_class(cls, path, q.Captures(), rows)
            with self.assertRaisesRegex(ValueError, 'differs from installed'):
                cls.setUpClass()
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(cls.shared_executable, generated / 'hia-elf-link-direct-shared')
            self.assertEqual(rows, [])

    def test_absent_installed_linker_refuses_with_no_partial_binding(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            (installed / 'hia-elf-link-direct-shared').unlink()
            rows = []
            q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', q.Captures(), rows)
            with self.assertRaises(FileNotFoundError):
                cls.setUpClass()
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(rows, [])

    def test_missing_normal_linker_is_not_substituted_from_the_package(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            actual = cls.setUpClass.__func__
            def setup(selected):
                actual(selected)
                del selected.shared_executable
            cls.setUpClass = classmethod(setup)
            rows = []
            q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', q.Captures(), rows)
            with self.assertRaisesRegex(ValueError, 'omitted a required tool'):
                cls.setUpClass()
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(rows, [])

    def test_equal_nonelf_linker_does_not_bind_the_compiler(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            for base, mode in ((generated, 0o700), (installed, 0o500)):
                path = base / 'hia-elf-link-direct-shared'
                path.chmod(0o600)
                path.write_bytes(b'ordinary text is not an executable')
                path.chmod(mode)
            rows = []
            q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', q.Captures(), rows)
            with self.assertRaisesRegex(ValueError, 'not the native ELF'):
                cls.setUpClass()
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(rows, [])

    def test_exact_bytes_replacement_of_captured_linker_remains_sticky(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            captures, rows = q.Captures(), []
            linker = installed / 'hia-elf-link-direct-shared'
            captures.file(linker, mode=0o500)
            replacement = Path(folder) / 'replacement'
            replacement.write_bytes(linker.read_bytes())
            replacement.chmod(0o500)
            os.replace(replacement, linker)
            q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', captures, rows)
            with self.assertRaisesRegex(ValueError, 'changed after admission'):
                cls.setUpClass()
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(rows, [])
            with self.assertRaisesRegex(ValueError, 'previously failed'):
                captures.unchanged()

    def test_compiler_replaced_during_linker_read_refuses_before_switch(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            captures, rows = q.Captures(), []
            actual_read = captures.file
            changed = []
            def read(path, **options):
                result = actual_read(path, **options)
                if path == installed / 'hia-elf-link-direct-shared' and not changed:
                    target = installed / 'hia-workspace-compile'
                    replacement = Path(folder) / 'replacement'
                    replacement.write_bytes(target.read_bytes())
                    replacement.chmod(0o500)
                    os.replace(replacement, target)
                    changed.append(True)
                return result
            q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', captures, rows)
            with patch.object(captures, 'file', side_effect=read), \
                 self.assertRaisesRegex(ValueError, 'changed after admission'):
                cls.setUpClass()
            self.assertEqual(changed, [True])
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(cls.shared_executable, generated / 'hia-elf-link-direct-shared')
            self.assertEqual(rows, [])

    def test_wrong_member_name_refuses_before_setup(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, _, installed = self.fixture(folder)
            with self.assertRaisesRegex(ValueError, 'member name differs'):
                q.bind_pipeline_class(cls, installed / 'other-name', q.Captures(), [])
            self.assertEqual(cls.setups, 0)

    def test_original_setup_failure_does_not_read_installed_tools(self):
        class Refusal:
            @classmethod
            def setUpClass(cls):
                raise RuntimeError('original setup failed')
        captures, rows = q.Captures(), []
        q.bind_pipeline_class(Refusal, Path('/not-read/hia-workspace-compile'), captures, rows)
        with patch.object(captures, 'file', side_effect=AssertionError('early installed read')), \
             self.assertRaisesRegex(RuntimeError, 'original setup failed'):
            Refusal.setUpClass()
        self.assertEqual(rows, [])


if __name__ == '__main__':
    unittest.main()
