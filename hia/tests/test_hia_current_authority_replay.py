# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete original qualifier preservation; no compiler or native execution."""
from __future__ import annotations
import ast
import copy
import importlib.util
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / 'authoring/current_authority_g3/run_authority.py'
spec = importlib.util.spec_from_file_location('current_authority_replay_controls', PATH)
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)


class AuthorityReplayControls(unittest.TestCase):
    def source(self, role):
        name = 'qualify_images.py' if role == 'serial' else 'qualify_packing.py'
        return (ROOT / 'authoring/current_authority' / name).read_bytes()

    def function(self, raw, name):
        rows = [node for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef) and node.name == name]
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_complete_original_sources_are_invertible_and_all_guards_remain(self):
        for role in ('serial', 'packing'):
            with self.subTest(role=role):
                original = self.source(role)
                derived, proof = replay.derive(role, original)
                restored = derived.decode()
                for before, after in reversed(proof['edits']):
                    self.assertEqual(restored.count(after), 1)
                    restored = restored.replace(after, before, 1)
                self.assertEqual(restored.encode(), original)
                guards = lambda raw: [ast.dump(n, include_attributes=False) for n in ast.walk(ast.parse(raw))
                                      if isinstance(n, (ast.Assert, ast.Raise))]
                self.assertEqual(guards(derived), guards(original))
                self.assertIs(proof['original_native_counts_and_budgets_unchanged'], True)
                self.assertIs(proof['native_execution_inferred_from_source'], False)

    def test_original_process_and_semantic_method_functions_are_exact(self):
        for role, names in (('serial', ('run_child', 'derive_support', 'capture_inputs')),
                ('packing', ('derive_packer', 'packer_mutations', 'original_functions', 'capture'))):
            original = self.source(role); derived, _ = replay.derive(role, original)
            for name in names:
                with self.subTest(role=role, function=name):
                    self.assertEqual(ast.dump(self.function(original, name), include_attributes=False),
                                     ast.dump(self.function(derived, name), include_attributes=False))

    def test_both_live_qualifiers_remove_single_compiler_and_direct_loader_bypass(self):
        for role in ('serial', 'packing'):
            raw, _ = replay.derive(role, self.source(role))
            function = self.function(raw, 'qualify')
            bad = [n for n in ast.walk(function) if isinstance(n, ast.Attribute)
                and isinstance(n.value, ast.Name) and n.value.id == 'compiler'
                and n.attr in ('compiler', 'compiler_sha256', '_core', '_loader')]
            self.assertEqual(bad, [])
            bypass = [n.func.id for n in ast.walk(function) if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name) and n.func.id in ('build_fixture', 'independent_compile')]
            self.assertEqual(bypass, [])
            constructors = [n for n in ast.walk(function) if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name) and n.func.id == 'CurrentPublicCompiler']
            self.assertEqual(len(constructors), 1)
            self.assertTrue({'g3_baseline', 'g3_generations'} <= {v.arg for v in constructors[0].keywords})

    def test_output_claim_precedes_all_current_owner_construction(self):
        for role in ('serial', 'packing'):
            raw, _ = replay.derive(role, self.source(role)); function = self.function(raw, 'qualify')
            calls = [n for n in ast.walk(function) if isinstance(n, ast.Call)]
            claim = [n for n in calls if isinstance(n.func, ast.Name) and n.func.id == 'current_driver_output_claimed']
            mkdir = [n for n in calls if isinstance(n.func, ast.Attribute) and n.func.attr == 'mkdir'
                and isinstance(n.func.value, ast.Name) and n.func.value.id == 'output']
            owners = [n for n in calls if isinstance(n.func, ast.Name) and n.func.id == 'CurrentPublicCompiler']
            self.assertEqual(len(claim), 1); self.assertEqual(len(mkdir), 1)
            self.assertLess(mkdir[0].lineno, claim[0].lineno)
            self.assertLess(claim[0].lineno, owners[0].lineno)
            self.assertNotIn('exist_ok', {v.arg for v in mkdir[0].keywords})

    def test_modified_original_or_unknown_role_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'original authority qualifier differs'):
            replay.derive('serial', self.source('serial') + b'\n')
        with self.assertRaisesRegex(ValueError, 'serial and packing'):
            replay.derive('other', self.source('serial'))

    def test_cached_module_is_refused_before_source_execution(self):
        name = '_authority_replay_cached_control'
        substitute = types.ModuleType(name)
        with mock.patch.dict(sys.modules, {name: substitute}):
            with self.assertRaisesRegex(ValueError, 'already loaded'):
                replay.captured(name, PATH, b'raise AssertionError("must not execute")')
            self.assertIs(sys.modules[name], substitute)

    def test_failed_captured_execution_cleans_only_its_own_registration(self):
        name = '_authority_replay_failed_control'
        with self.assertRaisesRegex(RuntimeError, 'controlled source failure'):
            replay.captured(name, PATH, b'raise RuntimeError("controlled source failure")')
        self.assertNotIn(name, sys.modules)

    def test_actual_isolated_entrypoint_help(self):
        result = subprocess.run([sys.executable, '-I', '-B', str(PATH), '--help'],
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--g3-baseline', result.stdout)
        self.assertIn('--g3-generations', result.stdout)
        self.assertIn('--role {serial,packing}', result.stdout)

    def test_fixture_adapter_returns_the_real_registered_module_not_a_context_manager(self):
        raw, _ = replay.derive('serial', self.source('serial'))
        qualify = self.function(raw, 'qualify')
        fixture = next(node for node in ast.walk(qualify)
                       if isinstance(node, ast.FunctionDef) and node.name == 'fixture_open')
        path = Path('/synthetic/registered/manifest.json')
        actual = object()
        compiler = types.SimpleNamespace(open_module=mock.Mock(return_value=actual))
        namespace = dict(Path=Path, fixture=path, compiler=compiler,
            registry=types.SimpleNamespace(products={str(path): {}}),
            pin=replay.pin, read=lambda p: b'original manifest', require=replay.require)
        exec(compile(ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(fixture)], type_ignores=[])),
             '<actual-derived-fixture-adapter>', 'exec'), namespace)
        result = namespace['fixture_open'](path, manifest_sha256=replay.pin(b'original manifest')['sha256'])
        self.assertIs(result, actual)
        compiler.open_module.assert_called_once_with(path)
        with self.assertRaisesRegex(ValueError, 'entropy fixture'):
            namespace['fixture_open'](path, manifest_sha256='0' * 64)
        namespace['registry'].products.clear()
        with self.assertRaisesRegex(ValueError, 'source registration'):
            namespace['fixture_open'](path, manifest_sha256=replay.pin(b'original manifest')['sha256'])

    def run_pack_observation(self, entry_calls=1, corrupt_tail=False, fail=False):
        raw, _ = replay.derive('packing', self.source('packing'))
        body = self.function(raw, 'qualify').body
        guarded = next(node for node in body if isinstance(node, ast.Try)).body
        start = next(i for i, node in enumerate(guarded) if isinstance(node, ast.Assign)
                     and isinstance(node.targets[0], ast.Tuple)
                     and [value.id for value in node.targets[0].elts] == ['observed_packer_calls', 'builder_packer_calls'])
        end = next(i for i, node in enumerate(guarded) if isinstance(node, ast.For)
                   and ast.unparse(node.target) == '(label, raw)')
        block = copy.deepcopy(guarded[start:end])
        class Packer:
            def __init__(self):
                self._entry = lambda *args: 3
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def invoke_raw(self, frame, **options):
                if fail:
                    raise RuntimeError('controlled actual-entry failure')
                for unused in range(entry_calls):
                    self._entry(b'actual input', len(frame), 0, 8 << 20, 0, 1 << 20)
                output = b'ELF' + b'\xcc' * ((8 << 20) - 3)
                if corrupt_tail:
                    output = output[:-1] + b'\0'
                return 3, output, b'\xa7' * (1 << 20)
        saved = []
        namespace = dict(opener=Packer, frame=b'complete original input',
            os=__import__('os'), require=replay.require, pin=replay.pin,
            read=lambda p: b'exact packer manifest', manifest=Path('/synthetic/packer.json'),
            output=Path('/synthetic/output'), profile={}, provenance={},
            layout=types.SimpleNamespace(validate_authority_layout=lambda *args: {'full_layout_checked': True}),
            put=lambda p, v: saved.append((p, v)))
        # Preserve the derived observation statements, including their nested
        # nonlocal counter, in an executable function with the original scope.
        wrapper = ast.parse('def observed():\n    pass\n').body[0]
        wrapper.body = block
        exec(compile(ast.fix_missing_locations(ast.Module(body=[wrapper], type_ignores=[])),
                     '<derived-packing-observation>', 'exec'), namespace)
        try:
            namespace['observed']()
        except BaseException:
            self.assertEqual(saved, [])
            raise
        self.assertEqual(len(saved), 1)
        return saved[0]

    def test_first_pack_receipt_uses_actual_count_full_buffers_and_pid(self):
        path, record = self.run_pack_observation()
        self.assertEqual(path.name, 'call.json')
        self.assertEqual(record['complete_observed_packer_calls'], 1)
        self.assertEqual(record['builder_packer_calls'], 1)
        self.assertEqual(record['pid'], __import__('os').getpid())
        self.assertEqual(record['code'], 3)
        self.assertEqual(record['output_sha256'], replay.pin(b'ELF' + b'\xcc' * ((8 << 20) - 3))['sha256'])
        self.assertEqual(record['workspace_sha256'], replay.pin(b'\xa7' * (1 << 20))['sha256'])
        self.assertEqual(record['scope'], 'initial-complete-pack-only')

    def test_zero_and_duplicate_packer_entry_do_not_write_a_receipt(self):
        for calls in (0, 2):
            with self.subTest(calls=calls), self.assertRaisesRegex(ValueError, 'call observation'):
                self.run_pack_observation(entry_calls=calls)

    def test_changed_output_tail_is_refused_before_receipt(self):
        with self.assertRaisesRegex(ValueError, 'unused output bytes'):
            self.run_pack_observation(corrupt_tail=True)

    def test_packer_exception_does_not_create_a_success_receipt(self):
        with self.assertRaisesRegex(RuntimeError, 'actual-entry failure'):
            self.run_pack_observation(fail=True)

    def run_serial_batch(self, mode='complete'):
        from contextlib import ExitStack
        raw, _ = replay.derive('serial', self.source('serial'))
        qualify = self.function(raw, 'qualify')
        execute = next(node for node in ast.walk(qualify)
                       if isinstance(node, ast.FunctionDef) and node.name == 'execute_body')
        paths = [Path('/synthetic/member-%d.json' % i) for i in range(9)]
        fixture = Path('/synthetic/fixture.json')
        expected = tuple(fixture if i == 7 else path for i, path in enumerate(paths))
        class Module:
            def __init__(self):
                self.closed = 0
            def close(self):
                self.closed += 1
        values = tuple(Module() for _ in expected)
        compiler = types.SimpleNamespace(open_modules=mock.Mock(return_value=values))
        checks = []
        def run(args):
            bridge = sys.modules['current_authority_candidate_adapter']
            selected = expected if mode == 'complete' else expected[:8]
            for path in selected:
                result = bridge.NativeModule(path, manifest_sha256=replay.pin(b'exact bytes')['sha256'])
                self.assertIs(result, values[expected.index(path)])
            if mode == 'exception':
                raise RuntimeError('actual original body failed')
            if mode == 'repeat':
                bridge.NativeModule(expected[0], manifest_sha256=replay.pin(b'exact bytes')['sha256'])
        namespace = dict(recheck=lambda: checks.append(True), types=types, Path=Path,
            require=replay.require, pin=replay.pin, read=lambda p: b'exact bytes',
            compiler=compiler, manifests=paths, fixture=fixture, sys=sys,
            root=Path('/synthetic/runtime'), view=Path('/synthetic/view'),
            CASE='tests/hia_native/caller_owner_export', support_path=Path('/synthetic/native_support.py'),
            graph=Path('/synthetic/graph.json'), output=Path('/synthetic/output'),
            ExitStack=ExitStack, module=lambda *args: types.SimpleNamespace(run=run))
        exec(compile(ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(execute)], type_ignores=[])),
                     '<actual-derived-timed-body>', 'exec'), namespace)
        with mock.patch.dict(sys.modules):
            try:
                namespace['execute_body']('native')
            finally:
                compiler.open_modules.assert_called_once_with(expected)
                self.assertTrue(all(item.closed == 1 for item in values))
        self.assertEqual(len(checks), 2)

    def test_batch_admission_remains_inside_the_original_timed_child(self):
        raw, _ = replay.derive('serial', self.source('serial'))
        qualify = self.function(raw, 'qualify')
        execute = next(node for node in ast.walk(qualify)
                       if isinstance(node, ast.FunctionDef) and node.name == 'execute_body')
        batches = [node for node in ast.walk(qualify) if isinstance(node, ast.Call)
                   and isinstance(node.func, ast.Attribute) and node.func.attr == 'open_modules']
        self.assertEqual(len(batches), 1)
        self.assertLess(execute.lineno, batches[0].lineno)
        self.assertGreater(execute.end_lineno, batches[0].end_lineno)
        self.run_serial_batch()

    def test_serial_body_failure_closes_all_prepared_batch_members(self):
        with self.assertRaisesRegex(RuntimeError, 'original body failed'):
            self.run_serial_batch('exception')

    def test_missing_or_repeated_semantic_consumer_member_refuses_and_closes(self):
        for mode in ('missing', 'repeat'):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, 'batch'):
                self.run_serial_batch(mode)


if __name__ == '__main__':
    unittest.main()
