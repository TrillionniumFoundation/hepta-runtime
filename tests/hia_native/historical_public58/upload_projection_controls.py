"""Source drift, ownership and receipt controls for the outer upload layer."""
from pathlib import Path
import importlib.util
import json
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
PREFIX = Path('tests/hia_native/historical_public58')
spec = importlib.util.spec_from_file_location('upload_controls_projection', ROOT / PREFIX / 'upload_projection.py')
projection = importlib.util.module_from_spec(spec)
spec.loader.exec_module(projection)


class UploadSourceProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='hia-upload-source-controls-')
        cls.folder = Path(cls.temporary.name)
        cls.source = cls.folder / 'current'
        cls.source.mkdir()
        routes, writer, reader, cls.profile, retained_native = projection.manifest(ROOT)
        _, _, routes_profile, writer_profile = routes.manifest(ROOT)
        binding = json.loads((ROOT / 'native/runtime_mcp_sources.json').read_bytes())
        names = set(binding['sources']) | set(retained_native) | set(cls.profile['exclude_native_sources'])
        names.update(routes_profile['workflow_inputs'])
        for prior_profile in (routes_profile, writer_profile):
            names.update(prior_profile['restore'])
            names.update(row['fixture'] for row in prior_profile['restore'].values())
        names.add('native/runtime_mcp_sources.json')
        names.update(p.relative_to(ROOT).as_posix() for p in (ROOT / PREFIX).rglob('*')
                     if p.is_file() and '__pycache__' not in p.parts and p.suffix != '.pyc')
        for name in sorted(names):
            source, target = ROOT / name, cls.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            target.chmod(source.stat().st_mode & 0o777)
        projection.admit(cls.source)

    @classmethod
    def tearDownClass(cls): cls.temporary.cleanup()

    def test_all_new_native_and_displaced_current_inputs_are_required(self):
        for name in sorted(set(self.profile['restore']) | set(self.profile['exclude_native_sources'])):
            path = self.source / name; raw = path.read_bytes()
            try:
                with self.subTest(path=name):
                    path.write_bytes(raw + b'\0')
                    with self.assertRaisesRegex(ValueError, 'preimage changed'):
                        projection.admit(self.source)
            finally: path.write_bytes(raw)

    def test_retained_inputs_and_fixed_authority_cannot_change(self):
        names = [row['fixture'] for row in self.profile['restore'].values()]
        names.append(self.profile['original_materializer']['fixture'])
        for name in names:
            path = self.source / name; raw = path.read_bytes()
            try:
                with self.subTest(path=name):
                    path.write_bytes(raw + b'\0')
                    with self.assertRaisesRegex(ValueError, 'preimage changed'):
                        projection.admit(self.source)
            finally: path.write_bytes(raw)
        path = self.source / projection.PROFILE; raw = path.read_bytes()
        try:
            forged = json.loads(raw); forged['restore'].clear()
            path.write_text(json.dumps(forged))
            with self.assertRaisesRegex(ValueError, 'authority changed'):
                projection.admit(self.source)
        finally: path.write_bytes(raw)

    def test_extra_native_and_nonrestored_bound_sources_are_refused(self):
        extra = self.source / 'native/undeclared_upload_route.hepta'
        try:
            extra.write_bytes(b'undeclared\n')
            with self.assertRaisesRegex(ValueError, 'native inventory changed'):
                projection.admit(self.source)
        finally: extra.unlink()
        binding = json.loads((self.source / 'native/runtime_mcp_sources.json').read_bytes())
        names = ['native/host_health_command.hepta', next(name for name in binding['sources']
                 if name.startswith('runtime_support/binary_upload/authoring/root/source/'))]
        for name in names:
            path = self.source / name; raw = path.read_bytes()
            try:
                with self.subTest(path=name):
                    path.write_bytes(raw + b'\0')
                    with self.assertRaisesRegex(ValueError, 'preimage changed'):
                        projection.admit(self.source)
            finally: path.write_bytes(raw)

    def test_source_and_root_redirects_are_refused(self):
        path = self.source / 'native/binary_upload_params.hepta'
        held = self.folder / 'held-upload-native'; path.rename(held)
        try:
            path.symlink_to(held)
            with self.assertRaisesRegex(ValueError, 'symbolic links'):
                projection.admit(self.source)
        finally: path.unlink(); held.rename(path)
        alias = self.folder / 'aliased-source'; alias.symlink_to(self.source, target_is_directory=True)
        try:
            with self.assertRaisesRegex(ValueError, 'ordinary complete upload source root'):
                projection.admit(alias)
        finally: alias.unlink()

    def test_original_reader_and_exact_materializer_inverse_are_required(self):
        for name, error in [(projection.READER, 'original public routes reader changed'),
                            (projection.MATERIALIZER, 'outer materializer inverse changed'),
                            (PREFIX / 'upload_projection.py', 'outer materializer inverse changed')]:
            path = self.source / name; raw = path.read_bytes()
            try:
                with self.subTest(path=str(name)):
                    path.write_bytes(raw + b'\n')
                    with self.assertRaisesRegex(ValueError, error):
                        projection.admit(self.source)
            finally: path.write_bytes(raw)

    def test_complete_projection_restores_the_original_public190_reader(self):
        output = self.folder / 'public190'
        routes, writer, reader, _ = projection.admit(self.source)
        before = writer.snapshot(self.source, reader)
        receipt = projection.project(self.source, output)
        self.assertEqual(writer.snapshot(self.source, reader), before)
        self.assertEqual(projection.verify(self.source, output)['status'], 'UPLOAD_SOURCE_PROJECTION_VERIFIED')
        routes.admit(output)
        self.assertEqual(len(receipt['restored_paths']), 7)
        self.assertEqual(len(receipt['excluded_native_paths']), 6)
        self.assertFalse((output / 'native/public_upload_frontend.hepta').exists())
        self.assertTrue((self.source / 'native/public_upload_frontend.hepta').is_file())
        self.assertEqual((output / projection.MATERIALIZER).read_bytes(),
                         (self.source / projection.MATERIALIZER_FIXTURE).read_bytes())
        self.assertEqual(writer.snapshot(self.source, reader), before)

    def test_projected_bytes_modes_and_false_execution_receipts_are_refused(self):
        output = self.folder / 'tampered-public190'
        projection.project(self.source, output)
        path = output / 'scripts/public_nine_build.py'; raw = path.read_bytes(); mode = path.stat().st_mode & 0o777
        try:
            path.write_bytes(raw + b'\0')
            with self.assertRaisesRegex(ValueError, 'receipt or files changed'):
                projection.verify(self.source, output)
            path.write_bytes(raw); path.chmod(mode ^ 0o100)
            with self.assertRaisesRegex(ValueError, 'receipt or files changed'):
                projection.verify(self.source, output)
        finally: path.write_bytes(raw); path.chmod(mode)
        path = output / projection.RECEIPT; raw = path.read_bytes()
        try:
            forged = json.loads(raw); forged['native_or_rust_executed'] = True
            path.write_text(json.dumps(forged))
            with self.assertRaisesRegex(ValueError, 'falsely qualifies'):
                projection.verify(self.source, output)
        finally: path.write_bytes(raw)

    def test_projection_cannot_reuse_an_output_or_write_inside_source(self):
        existing = self.folder / 'already-present'; existing.mkdir()
        for output in [existing, self.source / 'nested-result']:
            with self.subTest(output=str(output)), self.assertRaisesRegex(ValueError, 'fresh independent'):
                projection.project(self.source, output)
        self.assertEqual(list(existing.iterdir()), [])
        self.assertFalse((self.source / 'nested-result').exists())
