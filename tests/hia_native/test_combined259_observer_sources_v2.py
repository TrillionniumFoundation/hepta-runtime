"""Source and refusal controls for the independently named combined259 v2.

These controls do not execute native business or claim original native PASS.
They use complete retained source bodies and a small installer fixture only.
"""
from pathlib import Path
import ast
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
AUTHOR = 'authoring/runtime_combined259_qualification_v2/author.py'
RECIPE = 'authoring/runtime_combined259_qualification_v2/RECIPE.json'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


class ObserverSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.author = load('observer_v2_control_author', ROOT / AUTHOR)
        cls.recipe = json.loads((ROOT / RECIPE).read_bytes())
        cls.runner = load('observer_v2_control_runner', ROOT / 'scripts/qualify_hia_combined259_business_v2.py')

    def copy_source(self, folder):
        names = {AUTHOR, RECIPE}
        for row in self.recipe['files']:
            names.update((row['retained'], row['target']))
        for name in sorted(names):
            target = folder / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            target.chmod(0o644)
        return load('copied_observer_v2_' + folder.name, folder / AUTHOR)

    def test_all_seventeen_originals_inverse_and_business_ast(self):
        outputs, report = self.author.produce(ROOT, compare=True)
        self.assertEqual(len(outputs), 17)
        self.assertEqual(len(report['outputs']), 17)
        self.assertTrue(all(row['entire_original_byte_inverse'] and row['business_ast_equal']
                            for row in report['outputs']))
        self.assertEqual(sum(row['generation_admission_edits'] for row in report['outputs']), 7)
        self.assertEqual(sum(row['report_namespace_edits'] for row in report['outputs']), 8)
        self.assertFalse(report['native_executed'])
        self.assertFalse(report['historical_pass_transferred'])
        for name, raw in outputs.items():
            ast.parse(raw, filename=name)

    def test_changed_complete_original_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            author = self.copy_source(root)
            path = root / self.recipe['files'][0]['retained']
            path.write_bytes(path.read_bytes() + b'\n# changed original\n')
            with self.assertRaisesRegex(ValueError, 'complete original observer differs'):
                author.produce(root, compare=True)

    def test_changed_installed_observer_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            author = self.copy_source(root)
            path = root / self.recipe['files'][1]['target']
            path.write_bytes(path.read_bytes() + b'\n# changed installed source\n')
            with self.assertRaisesRegex(ValueError, 'installed derived observer differs'):
                author.produce(root, compare=True)

    def test_changed_recipe_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            author = self.copy_source(root)
            path = root / RECIPE
            path.write_bytes(path.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'fixed observer recipe identity differs'):
                author.produce(root, compare=True)

    def test_original_parent_symlink_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            author = self.copy_source(root)
            path = root / self.recipe['files'][0]['retained']
            parent, moved = path.parent, root / 'redirected'
            parent.rename(moved)
            parent.symlink_to(moved, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'observer source symlink'):
                author.produce(root, compare=True)

    def test_original_mode_change_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            author = self.copy_source(root)
            (root / self.recipe['files'][0]['retained']).chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'regular 0644'):
                author.produce(root, compare=True)

    def test_business_deadline_mutation_is_detected_outside_admission(self):
        row = next(row for row in self.recipe['files'] if row['original'].endswith('public_read_default/run.py'))
        old = (ROOT / row['retained']).read_text()
        generated = (ROOT / row['target']).read_text()
        self.assertEqual(generated.count('timeout=180'), 1)
        altered = generated.replace('timeout=180', 'timeout=181')
        self.assertNotEqual(self.author.normalized(old, row['edits'], 'before'),
                            self.author.normalized(altered, row['edits'], 'after'))

    def test_complete_subprocess_argv_and_timeout_ast_unchanged(self):
        def calls(raw):
            selected = []
            for node in ast.walk(ast.parse(raw)):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Attribute) and (
                            node.func.attr in ('run', 'Popen', 'wait', 'receive', 'settimeout')
                            or any(key.arg == 'timeout' for key in node.keywords)):
                        selected.append(ast.dump(node, include_attributes=False))
            return sorted(selected)
        for row in self.recipe['files']:
            with self.subTest(path=row['original']):
                self.assertEqual(calls((ROOT / row['retained']).read_bytes()),
                                 calls((ROOT / row['target']).read_bytes()))

    def test_original_qualified_graph_reader_and_profile_unchanged(self):
        authority = self.recipe['generation_admission_authority']
        raw = (ROOT / authority['path']).read_bytes()
        self.assertEqual(len(raw), authority['bytes'])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), authority['sha256'])
        graph = (ROOT / authority['graph']).read_bytes()
        self.assertEqual(hashlib.sha256(graph).hexdigest(), authority['graph_sha256'])

    def test_exact_canonical_python_and_all_lane_arguments(self):
        reference = Path('/opt/hostedtoolcache/Python/3.14.4/x64/bin/python3.14')
        self.assertEqual(self.runner.CANONICAL_PYTHON, reference)
        source, manifest, output = Path('/source'), Path('/build/manifest.json'), Path('/evidence')
        self.assertEqual([len(self.runner.lane_commands(source, manifest, reference, output, lane))
                          for lane in ('read', 'write', 'upload')], [1, 2, 2])
        for lane in ('read', 'write', 'upload'):
            for label, argv, result in self.runner.lane_commands(source, manifest, reference, output, lane):
                self.assertEqual(argv[:3], [str(reference), '-I', '-B'])
                self.assertIn(str(manifest), argv)
                if lane != 'read':
                    self.assertEqual(argv[argv.index('--transport') + 1], 'loopback')
                if label == 'lifecycle':
                    self.assertEqual(argv[argv.index('--business-evidence') + 1], str(output / 'business'))
        upload = self.runner.lane_commands(source, manifest, reference, output, 'upload')[0][1]
        self.assertEqual(upload[upload.index('--original') + 1], '/source/src/mcp/runtime')
        tree = ast.parse((ROOT / 'scripts/qualify_hia_combined259_business_v2.py').read_bytes())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'run':
                self.assertNotIn('timeout', {kw.arg for kw in node.keywords})

    def producer(self):
        return dict(schema='hepta.runtime.combined259.fresh-native-build-observation.v1',
                    status='COMBINED259_NATIVE_BUILD_PASS', subject_commit='a' * 40,
                    observer_commit='b' * 40, event_commit='c' * 40, invocation='100-1',
                    direct_members=154, physical_images=158, runtime_hia_images=259,
                    public_mcp_qualified=False, historical_native_pass_transferred=False)

    def test_other_head_or_event_build_is_refused(self):
        for field in ('subject_commit', 'observer_commit', 'event_commit'):
            value = self.producer()
            value[field] = 'd' * 40
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'identity differs'):
                self.runner.require_build_identity(value, 'a' * 40, 'b' * 40, 'c' * 40, '100-2')

    def test_other_invocation_and_later_attempt_are_refused(self):
        self.runner.require_build_identity(self.producer(), 'a' * 40, 'b' * 40, 'c' * 40, '100-2')
        for invocation in ('101-1', '100-3', '100-0', 'not-a-run'):
            value = self.producer()
            value['invocation'] = invocation
            with self.subTest(invocation=invocation), self.assertRaisesRegex(ValueError, 'invocation or later attempt'):
                self.runner.require_build_identity(value, 'a' * 40, 'b' * 40, 'c' * 40, '100-2')

    def test_legacy_build_or_transferred_public_pass_is_refused(self):
        for field, value in (('runtime_hia_images', 249), ('public_mcp_qualified', True),
                             ('historical_native_pass_transferred', True), ('status', 'PASS')):
            producer = self.producer()
            producer[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.runner.require_build_identity(producer, 'a' * 40, 'b' * 40, 'c' * 40, '100-1')


class CanonicalPythonInstallerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.installer = load('observer_v2_control_installer', ROOT / 'scripts/hia_combined259_python_install_v2.py')

    def archive(self, path, rows=None):
        if rows is None:
            rows = [('bin', 'directory', 0o755, None),
                    ('bin/python3.14', 'regular', 0o755, b'complete fixture bytes\x00\xff'),
                    ('bin/python3', 'symlink', 0o777, 'python3.14'),
                    ('lib', 'directory', 0o755, None),
                    ('lib/data', 'regular', 0o644, b'library bytes')]
        with tarfile.open(path, 'w:gz', format=tarfile.PAX_FORMAT) as archive:
            for name, kind, mode, value in rows:
                member = tarfile.TarInfo(name)
                member.mode = mode
                if kind == 'directory':
                    member.type = tarfile.DIRTYPE
                    archive.addfile(member)
                elif kind == 'symlink':
                    member.type, member.linkname = tarfile.SYMTYPE, value
                    archive.addfile(member)
                elif kind == 'hardlink':
                    member.type, member.linkname = tarfile.LNKTYPE, value
                    archive.addfile(member)
                else:
                    member.size = len(value)
                    archive.addfile(member, io.BytesIO(value))

    def test_complete_small_fixture_bytes_modes_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            archive, stage = root / 'python.tar.gz', root / 'stage'
            self.archive(archive)
            expected, metadata = self.installer.archive_inventory(archive, prefix=root / 'prefix')
            self.assertEqual(metadata['counts'], dict(regular=2, directory=2, symlink=1))
            stage.mkdir()
            actual = self.installer.extract_exact(archive, stage, expected, metadata['root_mode'])
            self.assertEqual(actual['members'], 5)
            self.assertEqual(self.installer.physical_inventory(stage), expected)
            self.assertEqual(os.readlink(stage / 'bin/python3'), 'python3.14')
            self.assertEqual(stat.S_IMODE((stage / 'bin/python3.14').stat().st_mode), 0o755)

    def test_archive_traversal_absolute_and_duplicate_names_refused(self):
        for name in ('../escape', '/absolute', 'bin/../escape', 'bin//empty'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'bad.tar.gz'
                self.archive(path, [(name, 'regular', 0o644, b'bad')])
                with self.assertRaises(ValueError):
                    self.installer.archive_inventory(path)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'duplicate.tar.gz'
            self.archive(path, [('same', 'regular', 0o644, b'a'), ('same', 'regular', 0o644, b'b')])
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                self.installer.archive_inventory(path)

    def test_archive_symlink_escape_and_hardlink_refused(self):
        for kind, target in (('symlink', '../escape'), ('symlink', '/outside'), ('hardlink', 'other')):
            with self.subTest(kind=kind, target=target), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / 'bad.tar.gz'
                self.archive(path, [('alias', kind, 0o777, target)])
                with self.assertRaises(ValueError):
                    self.installer.archive_inventory(path)

    def test_archive_child_below_symlink_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'bad.tar.gz'
            self.archive(path, [('folder', 'symlink', 0o777, 'other'),
                                ('folder/child', 'regular', 0o644, b'bad')])
            with self.assertRaisesRegex(ValueError, 'parent is missing or redirected'):
                self.installer.archive_inventory(path)

    def test_existing_prefix_byte_or_extra_member_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            archive, stage = root / 'archive.tar.gz', root / 'prefix'
            self.archive(archive)
            expected, metadata = self.installer.archive_inventory(archive)
            stage.mkdir()
            self.installer.extract_exact(archive, stage, expected, metadata['root_mode'])
            (stage / 'lib/data').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'bytes, modes, links or membership'):
                self.installer.verify_prefix(stage, expected, metadata['root_mode'])
            (stage / 'lib/data').write_bytes(b'library bytes')
            (stage / 'unexpected').write_bytes(b'extra')
            with self.assertRaisesRegex(ValueError, 'bytes, modes, links or membership'):
                self.installer.verify_prefix(stage, expected, metadata['root_mode'])

    def test_prefix_hardlinks_and_fifo_refused_without_opening(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(strict=True)
            (root / 'one').write_bytes(b'bytes')
            os.link(root / 'one', root / 'two')
            with self.assertRaisesRegex(ValueError, 'hard link or special'):
                self.installer.physical_inventory(root)
            (root / 'two').unlink()
            os.mkfifo(root / 'fifo')
            with self.assertRaisesRegex(ValueError, 'hard link or special'):
                self.installer.physical_inventory(root)

    def test_official_archive_identity_and_complete_members_are_fixed(self):
        self.assertEqual(self.installer.ARCHIVE_SHA256,
                         '2fda58ccb07f75bd70eb104106814234bcd9106576a64a371708e7cff3abb9f2')
        self.assertEqual(self.installer.PREFIX, Path('/opt/hostedtoolcache/Python/3.14.4/x64'))
        self.assertEqual(self.installer.COUNTS, dict(regular=9197, directory=492, symlink=8))
        self.assertEqual(self.installer.EXPECTED_MEMBERS, 9697)
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / 'small.tar.gz'
            self.archive(archive)
            with self.assertRaisesRegex(ValueError, 'official archive membership differs'):
                self.installer.archive_inventory(archive, expected_counts=self.installer.COUNTS)


if __name__ == '__main__':
    unittest.main(verbosity=2)
