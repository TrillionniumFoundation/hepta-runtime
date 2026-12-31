#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real fork/read controls; no current compiler or authority native PASS is claimed."""
from pathlib import Path
import ast
import json
import hashlib
import os
import sys
import tempfile
import types
import unittest

legacy = types.ModuleType('_fork_read_original_session_controls')
legacy.__file__ = str(Path(__file__).with_name('source_controls.py'))
exec(compile(Path(legacy.__file__).read_bytes(), legacy.__file__, 'exec'), legacy.__dict__)
a = legacy.a
ROOT = Path(__file__).resolve().parents[2]
base = legacy.module('_fork_read_base_compiler', ROOT / 'scripts/public_hia_service_compiler.py')
g3 = legacy.module('_fork_read_g3_compiler', ROOT / 'scripts/public_hia_service_g3.py')
public = legacy.module('_fork_read_public_compiler', ROOT / 'scripts/public_current_member_compiler.py')
original = legacy.module('_fork_read_original_authority', ROOT / 'authoring/current_authority/qualify_images.py')
replay = legacy.module('_fork_read_current_authority', ROOT / 'authoring/current_authority_g3/run_authority.py')
Compiler = g3.compiler_type(base.compiler_api())


def refusal(action):
    try:
        action()
    except (ValueError, OSError) as error:
        return type(error).__name__, str(error)
    return 'accepted', None


class ForkReadWorkerPolicyControls(unittest.TestCase):
    def fixture(self, temporary):
        context, session, values, domain, physical, output = legacy.ConstructionSessionControls.fixture(self, temporary)
        self.addCleanup(session.close)
        compiler = Compiler.__new__(Compiler)
        compiler.driver_session, compiler.admission, compiler.hepta = session, a, context.root
        return compiler, context, session, values, physical, output

    def owner(self, context, output, label, action=None):
        observation = output / (label + '.observation.json')
        def execute():
            try:
                (action or context.recheck)()
            except (ValueError, OSError) as error:
                observation.write_text(json.dumps({'accepted': False, 'type': type(error).__name__, 'error': str(error)}))
                raise
            observation.write_text(json.dumps({'accepted': True}))
        error = None
        try:
            process = original.run_child(label, execute, output, 60)
        except ValueError as failure:
            error = str(failure)
            process = json.loads((output / (label + '.process.json')).read_bytes())
        self.assertEqual(process['timeout_seconds'], 60)
        self.assertFalse(process['timed_out'])
        return process, json.loads(observation.read_bytes()), error

    def test_explicit_serial_read_checks_in_actual_original_fork(self):
        with tempfile.TemporaryDirectory() as temporary:
            compiler, context, session, _, _, output = self.fixture(temporary)
            compiler.start_read_workers(1)
            self.assertIsNone(session.read_pool)
            self.assertFalse(hasattr(compiler, '_source_read_pool'))
            process, observed, error = self.owner(context, output, 'serial')
            self.assertEqual(process['returncode'], 0)
            self.assertEqual(observed, {'accepted': True})
            self.assertIsNone(error)
            context.recheck()
            session.recheck()

    def test_four_readers_still_refuse_inheritance_in_actual_original_fork(self):
        with tempfile.TemporaryDirectory() as temporary:
            compiler, context, session, _, _, output = self.fixture(temporary)
            compiler.start_read_workers(4)
            context.recheck()
            workers = list(session.read_pool.executor._processes.values())
            process, observed, error = self.owner(context, output, 'parallel')
            self.assertEqual(process['returncode'], 1)
            self.assertFalse(observed['accepted'])
            self.assertIn('original owner', observed['error'])
            self.assertIn('actual authority process failed', error)
            context.recheck()
            session.close()
            self.assertTrue(all(not p.is_alive() and p.exitcode is not None for p in workers))

    def test_serial_reader_does_not_grant_a_native_session_to_the_child(self):
        with tempfile.TemporaryDirectory() as temporary:
            compiler, context, session, _, _, output = self.fixture(temporary)
            compiler.start_read_workers(1)
            def native_request():
                with session.request():
                    raise AssertionError('foreign native session was admitted')
            process, observed, _ = self.owner(context, output, 'native-session', native_request)
            self.assertEqual(process['returncode'], 1)
            self.assertIn('current G3 construction session is not live in its original owner', observed['error'])
            session.recheck()

    def test_serial_fork_retains_each_original_physical_refusal(self):
        for change in ('bytes', 'restored-mtime', 'inode', 'mode', 'missing', 'extra', 'hardlink', 'symlink'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                compiler, context, session, _, _, output = self.fixture(temporary)
                compiler.start_read_workers(1)
                path = context.generations / 'original.bin'
                if change in ('bytes', 'restored-mtime'):
                    before = path.stat()
                    path.write_bytes(b'changed original bytes')
                    if change == 'restored-mtime':
                        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
                elif change == 'inode':
                    replacement = output / 'replacement'
                    replacement.write_bytes(path.read_bytes())
                    replacement.chmod(path.stat().st_mode & 0o777)
                    os.replace(replacement, path)
                elif change == 'mode':
                    path.chmod((path.stat().st_mode & 0o777) ^ 0o040)
                elif change == 'missing':
                    path.unlink()
                elif change == 'extra':
                    (context.generations / 'extra.bin').write_bytes(b'extra')
                elif change == 'hardlink':
                    os.link(path, output / 'alias')
                else:
                    replacement = output / 'replacement'
                    os.replace(path, replacement)
                    path.symlink_to(replacement)
                expected = refusal(context.recheck)
                self.assertNotEqual(expected[0], 'accepted')
                process, observed, _ = self.owner(context, output, change)
                self.assertEqual(process['returncode'], 1)
                self.assertEqual((observed['type'], observed['error']), expected)
                self.assertIsNone(session.read_pool)

    def test_strategy_is_selected_once_and_never_after_a_failed_pool(self):
        with tempfile.TemporaryDirectory() as temporary:
            compiler, context, session, _, _, _ = self.fixture(temporary)
            compiler.start_read_workers(4)
            context.recheck()
            (context.generations / 'original.bin').write_bytes(b'changed original bytes')
            self.assertNotEqual(refusal(context.recheck)[0], 'accepted')
            self.assertTrue(session.read_pool.failed)
            with self.assertRaisesRegex(ValueError, 'selected once'):
                compiler.start_read_workers(1)
            self.assertIsNotNone(session.read_pool)
            self.assertEqual(compiler.read_workers, 4)
        with tempfile.TemporaryDirectory() as temporary:
            compiler, _, session, _, _, _ = self.fixture(temporary)
            compiler.start_read_workers(1)
            with self.assertRaisesRegex(ValueError, 'selected once'):
                compiler.start_read_workers(4)
            self.assertIsNone(session.read_pool)

    def test_invalid_or_active_selection_refuses_before_a_pool_exists(self):
        with tempfile.TemporaryDirectory() as temporary:
            compiler, _, session, _, _, _ = self.fixture(temporary)
            for workers in (True, False, 0, 2, 3, 5, -1, 1.0, '1', None):
                with self.subTest(workers=workers), self.assertRaises(ValueError):
                    compiler.start_read_workers(workers)
                self.assertIsNone(session.read_pool)
                self.assertFalse(hasattr(compiler, 'read_workers'))
            with session.request():
                with self.assertRaisesRegex(ValueError, 'fresh idle'):
                    compiler.start_read_workers(1)
            self.assertIsNone(session.read_pool)

    def test_both_original_qualifiers_preserve_named_profile_and_process_guards(self):
        frozen = {
            'scripts/public_current_member_compiler.py': '17ec1f2a41cf84082b406bf93d4130a59a97c25e6eaed4b1c9b033d74ff7bc9f',
            'authoring/current_authority_g3/run_authority.py': '1252850d4d5b0145d66ee322b56b23a9bc169fd50590a5cfc2221b0b26cf905c',
        }
        for path, digest in frozen.items():
            self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), digest)
        for role, filename in (('serial', 'qualify_images.py'), ('packing', 'qualify_packing.py')):
            raw = (ROOT / 'authoring/current_authority' / filename).read_bytes()
            derived, proof = replay.derive(role, raw)
            tree = ast.parse(derived)
            calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                     and isinstance(node.func, ast.Name) and node.func.id == 'CurrentPublicCompiler']
            self.assertEqual(len(calls), 1)
            selected = [item.value for item in calls[0].keywords if item.arg == 'compiler_profile']
            self.assertEqual(len(selected), 1)
            self.assertEqual(ast.dump(selected[0]), ast.dump(ast.parse('args.compiler_profile', mode='eval').body))
            self.assertFalse(any(item.arg == 'read_workers' for item in calls[0].keywords))
            restored = derived.decode()
            for before, after in reversed(proof['edits']):
                self.assertEqual(restored.count(after), 1)
                restored = restored.replace(after, before, 1)
            self.assertEqual(restored.encode(), raw)
            guards = lambda value: [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(value))
                                     if isinstance(node, (ast.Assert, ast.Raise))]
            self.assertEqual(guards(derived), guards(raw))
            if role == 'serial':
                original_child = next(n for n in ast.parse(raw).body if isinstance(n, ast.FunctionDef) and n.name == 'run_child')
                current_child = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'run_child')
                self.assertEqual(ast.dump(current_child, include_attributes=False), ast.dump(original_child, include_attributes=False))

    def test_source_profile_defaults_to_four_and_refuses_other_exact_types(self):
        self.assertEqual(g3.selected_read_workers({}), 4)
        self.assertEqual(g3.selected_read_workers({'evidence_read_workers': 4}), 4)
        self.assertEqual(g3.selected_read_workers({'evidence_read_workers': 1}), 1)
        for workers in (True, False, 0, 2, 3, 5, -1, 1.0, 4.0, '1', None, [], {}):
            with self.subTest(workers=workers), self.assertRaisesRegex(ValueError, 'one or four'):
                g3.selected_read_workers({'evidence_read_workers': workers})
        for value in (None, [], (), True):
            with self.subTest(profile=value), self.assertRaisesRegex(ValueError, 'profile object'):
                g3.selected_read_workers(value)


if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(ForkReadWorkerPolicyControls))
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses:
        raise SystemExit('every original-fork reader control must execute')
    raise SystemExit(0 if result.wasSuccessful() else 1)
