"""Source and complete-byte relation controls; no native image is executed."""
import hia_native_read_package_context as _package_context
import ast
import copy
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest import mock
from experiments.hia_native_worker_read_declared_v1 import build_artifact as m
from experiments.hia_native_worker_read_declared_v1 import artifact_host_build as host

class CurrentArtifactSourceControls(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.baseline, _ = m.current.load_manifest()
        retained = os.environ.get('HIA_ARTIFACT_HOST_BUILD_EVIDENCE')
        if retained:
            cls.folder = Path(retained).absolute()
        else:
            cls.temporary = tempfile.TemporaryDirectory(prefix='hia-artifact-host-source-')
            cls.addClassCleanup(cls.temporary.cleanup)
            cls.folder = Path(cls.temporary.name) / 'host-author'
        with mock.patch.dict(os.environ, {'PATH': ''}):
            cls.prefix, cls.holes, cls.products, cls.author = host.author_template(cls.folder)

    def test_current_author_reproduces_complete_policy_and_packer(self):
        expected = (self.products['policy.hepta'], self.products['packer.hepta'])
        for path, raw in zip(m.HIA[:2], expected):
            self.assertEqual(m.admission.capture(m.ROOT, path, self.baseline['core_files'][path]), raw)
        for path in (*m.HIA, m.GENERATOR, m.ADAPTER, m.CONTROL, m.STORE_CONTROL):
            self.assertIn(path, self.baseline['core_files'])

    def test_full_adapter_and_each_component_are_preserved(self):
        policy, stream = (bytes(range(256)) * 2, b'stream-digest-body\x00\xff')
        packet, image = m.packed_relation(self.prefix, self.holes, policy, stream)
        self.assertEqual(struct.unpack('<3Q', packet[:24]), (m.MAGIC, len(policy), len(stream)))
        self.assertEqual(packet[24:], policy + stream)
        self.assertEqual(image[len(self.prefix):], policy + stream)
        expected = bytearray(self.prefix)
        struct.pack_into('<2Q', expected, 96, len(image), len(image))
        for name, at in self.holes.items():
            target = len(self.prefix) + (len(policy) if name == 'sha_hole' else 0)
            self.assertEqual(at + 4 + struct.unpack_from('<i', image, at)[0], target)
            struct.pack_into('<i', expected, at, target - at - 4)
        self.assertEqual(image[:len(self.prefix)], expected)

    def test_invalid_adapter_component_and_original_capacity_are_refused(self):
        corrupt = bytearray(self.prefix)
        corrupt[self.holes['policy_hole'] - 1] = 233
        entries = [dict(self.holes, sha_hole=True), dict(self.holes, sha_hole=len(self.prefix) - 3), dict(self.holes, sha_hole=self.holes['policy_hole'])]
        for prefix, holes, policy, stream in [(bytes(corrupt), self.holes, b'p', b's'), (b'not an ELF', self.holes, b'p', b's'), (self.prefix, self.holes, b'', b's'), (self.prefix, self.holes, b'p', b''), (self.prefix, self.holes, bytes(1 << 20), b's'), *[(self.prefix, holes, b'p', b's') for holes in entries]]:
            with self.subTest(holes=holes), self.assertRaises(ValueError):
                m.packed_relation(prefix, holes, policy, stream)

    def test_all_original_kernel_methods_and_budgets_remain_present(self):
        raw = m.admission.capture(m.ROOT, m.CONTROL, self.baseline['core_files'][m.CONTROL])
        inventory = m.kernel_inventory(raw)
        self.assertEqual({name for name in inventory if name.startswith('test_')}, set(m.KERNEL_TESTS))
        self.assertEqual(len(m.KERNEL_TESTS), 10)
        self.assertTrue({'setUp', 'race', 'run_app'} <= inventory.keys())
        tree = ast.parse(raw)
        cls = next((node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'ArtifactPublicationKernelTests'))
        altered = copy.deepcopy(tree)
        other = next((node for node in altered.body if isinstance(node, ast.ClassDef) and node.name == cls.name))
        other.body = [node for node in other.body if not (isinstance(node, ast.FunctionDef) and node.name == m.KERNEL_TESTS[0])]
        with self.assertRaises(ValueError):
            m.kernel_inventory(ast.unparse(altered))
        self.assertIn('timeout=30', ast.unparse(next((node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == 'run_app'))))
        self.assertEqual(m.OPERATIONS, ('publish', 'verify', 'withdraw', 'store-put', 'store-get', 'store-hash'))
        self.assertEqual(len(m.current.FALSE_BOUNDARIES), 7)

    def test_all_original_store_methods_including_64MiB_and_fsync_are_retained(self):
        raw = m.admission.capture(m.ROOT, m.STORE_CONTROL, self.baseline['core_files'][m.STORE_CONTROL])
        inventory = m.kernel_inventory(raw, 'store')
        self.assertEqual({name for name in inventory if name.startswith('test_')}, set(m.STORE_KERNEL_TESTS))
        self.assertEqual(len(m.STORE_KERNEL_TESTS), 9)
        self.assertTrue({'setUp', 'run_store', 'delayed_link_race'} <= inventory.keys())
        tree = ast.parse(raw)
        cls = next((node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'AgentArtifactStoreKernelTests'))
        self.assertIn('timeout=60', ast.unparse(next((node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == 'run_store'))))
        for family in ('unknown', 'publication'):
            with self.assertRaises(ValueError):
                m.kernel_inventory(raw, family)

    def test_empty_PATH_author_keeps_all_original_commands_and_confirmed_cleanup(self):
        report = self.author
        self.assertTrue(report['passed'] and report['source_after'])
        self.assertFalse(report['native_hia_executed'])
        self.assertEqual((report['qualification_seconds'], report['cleanup_seconds']), (20, 3))
        self.assertTrue(report['owner']['cleanup']['observed_echild'])
        self.assertTrue(report['original_outputs_reconciled_after_ECHILD'])
        self.assertEqual([row['tool'] for row in report['host_tool_calls']], list(host.TOOLS) * 2)
        for row in report['host_tool_calls']:
            self.assertEqual(row['command'][0], str(self.folder / 'tools' / row['tool']))
            self.assertEqual(row['returncode'], 0)
            for stream in ('stdout', 'stderr'):
                self.assertEqual(host.admission.pin((self.folder / row[stream + '_file']).read_bytes()), row[stream])

class ArtifactHostRefusalControls(unittest.TestCase):

    def test_foreign_command_and_changed_captured_tool_refuse_before_process_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            tools = host.capture_tools(folder)
            commands = host.PinnedCommands(folder, tools)
            with mock.patch.object(host.subprocess, 'run', side_effect=AssertionError('must not launch')) as launch:
                with self.assertRaisesRegex(ValueError, 'unbound'):
                    commands.run(['sh', '-c', 'anything'], check=True, capture_output=True)
                path = folder / 'tools/as'
                path.chmod(384)
                path.write_bytes(path.read_bytes() + b'changed')
                path.chmod(320)
                with self.assertRaisesRegex(ValueError, 'bytes or permissions'):
                    commands.run(['as', '--64', 'unused'], check=True, capture_output=True)
                launch.assert_not_called()

    def test_unconfirmed_owner_cannot_publish_template_or_claim_completion(self):
        from tools import hia_selfhost_process_owner as owner
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory) / 'host-author'
            with mock.patch.object(owner, 'run_owned', return_value={'status': 'OWNED_PROCESS_COMPLETED', 'returncode': 0, 'supervisor_returncode': 0, 'cleanup': {'complete': False}}) as run:
                with self.assertRaisesRegex(ValueError, 'did not complete'):
                    host.author_template(folder)
            run.assert_called_once()
            self.assertEqual(run.call_args.kwargs['env']['PATH'], '')
            self.assertEqual(run.call_args.kwargs['qualification_seconds'], 20)
            self.assertEqual(run.call_args.kwargs['cleanup_seconds'], 3)
            self.assertFalse((folder / 'template.bin').exists())
            self.assertFalse(json.loads((folder / 'component-result.json').read_bytes())['passed'])

    def test_failed_tool_plus_stream_retention_failure_preserves_original_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            commands = host.PinnedCommands(folder, host.capture_tools(folder))
            result = subprocess.CompletedProcess(['as', '--64'], 7, b'out', b'original assembler error')
            with mock.patch.object(host.subprocess, 'run', return_value=result), mock.patch.object(host, 'save', side_effect=OSError(28, 'evidence full')):
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    commands.run(['as', '--64'], check=True, capture_output=True)
            self.assertEqual(caught.exception.returncode, 7)
            self.assertEqual(caught.exception.stderr, b'original assembler error')
            self.assertTrue(any(('stdout-retention' in note and 'stderr-retention' in note for note in caught.exception.__notes__)))

    def test_build_timeout_plus_BUILD_retention_failure_preserves_primary_and_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            compiler = root / 'fixture-compiler-never-executed'
            compiler.write_bytes(b'not a native image')
            primary = subprocess.TimeoutExpired(['host-author'], 20, output=b'out', stderr=b'err')
            retained, closed = ([], [])
            original_close, original_save = (m.NativeStages.close, m.save)

            def close(stages):
                original_close(stages)
                closed.append((len(stages.calls), len(stages.attempts)))

            def save(path, raw, mode=384):
                if path.name == 'BUILD.json':
                    retained.append(json.loads(raw))
                    raise OSError(28, 'evidence full')
                return original_save(path, raw, mode)
            with mock.patch.object(m, 'B3_BYTES', compiler.stat().st_size), mock.patch.object(m, 'B3_SHA256', m.admission.pin(compiler.read_bytes())['sha256']), mock.patch.object(m, 'author_template', side_effect=primary) as author, mock.patch.object(m.NativeStages, 'close', close), mock.patch.object(m, 'save', side_effect=save):
                with self.assertRaises(subprocess.TimeoutExpired) as caught:
                    m.build(m.ROOT, compiler, root / 'build')
            self.assertIs(caught.exception, primary)
            author.assert_called_once()
            self.assertEqual(closed, [(0, 0)])
            self.assertEqual(len(retained), 1)
            self.assertFalse(retained[0]['passed'])
            self.assertTrue(retained[0]['source_after'] and retained[0]['mappings_closed'])
            self.assertTrue(all((retained[0][key] is False for key in m.current.FALSE_BOUNDARIES)))
            self.assertTrue(any(('report-retention' in note for note in primary.__notes__)))
            failed = OSError(28, 'evidence full')
            with mock.patch.object(m, 'save', side_effect=failed):
                with self.assertRaises(m.admission.SourceRefused) as caught:
                    m.retain_report(root, {'passed': False}, None, [])
            self.assertIs(caught.exception.__cause__, failed)
if __name__ == '__main__':
    unittest.main()
