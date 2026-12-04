#!/usr/bin/env python3
"""Exact original Python snapshot bodies over private physical data fixtures.

No original recipe, native program, Rust compiler, or retained artifact is run.
The complete original byte snapshot and eight-field identity functions are
compiled unchanged; the two source checks are extracted as exact statements.
"""
import argparse
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import types
import unittest

HERE = Path(__file__).resolve().parent
SUPPORT = HERE.parent / 'runtime-v2-batch-original-independent-v1/source'
SCOPES = {
    'params': 'tests/hia_native/test_batch_edit_params_original_evidence.py',
    'diff': 'tests/hia_native/test_batch_diff_original_evidence.py',
}
EXPECTED = json.loads((HERE / 'exact-successor.json').read_bytes())
ROWS = {r['path']: r for r in EXPECTED['rows']}
FIELDS = ['st_dev','st_ino','st_mode','st_uid','st_nlink','st_size','st_mtime_ns','st_ctime_ns']
OBSERVATIONS = []
VARIANT = None

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def read_pinned(path, expected):
    raw = path.read_bytes()
    assert pin(raw) == expected
    return raw

def definitions(raw, path, names, namespace):
    tree = ast.parse(raw, filename=str(path))
    selected = [copy.deepcopy(n) for n in tree.body
                if isinstance(n, ast.FunctionDef) and n.name in names]
    assert {n.name for n in selected} == set(names)
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(path), 'exec'), namespace)
    return tree

def load_guard():
    pp = SUPPORT / 'hia_native_prepare.exact.py'
    raw = pp.read_bytes()
    assert pin(raw)['git_blob'] == '921f73913d8682f033e16c64faf5b6943b3b0c65'
    ns = {'os': os, 'Path': Path, 'stat': stat, 'hashlib': hashlib}
    tree = definitions(raw, pp, {'require','snapshot'}, ns)
    for name in ('DIRECTORIES','ROOT_FILES'):
        value = next(n.value for n in tree.body if isinstance(n, ast.Assign)
                     and any(isinstance(t, ast.Name) and t.id == name for t in n.targets))
        ns[name] = ast.literal_eval(value)
    preparation = types.SimpleNamespace(snapshot=ns['snapshot'])
    fp = SUPPORT / 'hia_native_filesystem_hex_profile.py'
    full = fp.read_bytes()
    assert pin(full)['git_blob'] == 'bb489cce7476362a8c999c2c5c1cb777b7ea65f7'
    fs = {'os': os, 'Path': Path, 'stat': stat, 'preparation': preparation}
    tree = definitions(full, fp, {'require','_relative','_stamp','_identities'}, fs)
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Selection')
    verify = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == 'verify')
    guards = copy.deepcopy(verify.body[1:3])
    assert [ast.get_source_segment(full.decode(), n) for n in verify.body[1:3]] == [
        'require(preparation.snapshot(self.source) == self.expected, "complete original source changed")',
        'require(_identities(self.source, self.expected) == self.source_files, "original source member identity changed")']
    selected = copy.deepcopy(verify)
    selected.name = 'guard_source_only'
    selected.body = guards
    exec(compile(ast.Module(body=[selected], type_ignores=[]), str(fp), 'exec'), fs)
    return preparation.snapshot, fs['_identities'], fs['guard_source_only'], fs['_stamp']

SNAPSHOT, IDENTITIES, GUARD, STAMP = load_guard()

def exact_functions(scope, source, output, baseline):
    relative = SCOPES[scope]
    path = HERE / VARIANT / relative
    raw = read_pinned(path, ROWS[relative][VARIANT])
    ns = {'ROOT': source, 'OUTPUT': output, 'BASELINE': baseline,
          'Path': Path, 'hashlib': hashlib, 'os': os, 'shutil': shutil}
    tree = definitions(raw, path, {'snapshot','replace'} | ({'sha','pin'} if scope == 'diff' else set()), ns)
    if scope == 'params':
        assignment = next(n for n in tree.body if isinstance(n, ast.Assign)
                          and any(isinstance(t, ast.Name) and t.id == 'sha' for t in n.targets))
        exec(compile(ast.Module(body=[assignment], type_ignores=[]), str(path), 'exec'), ns)
    return ns

class PrivateFixture:
    def __init__(self, scope):
        self.scope = scope
        self.temp = tempfile.TemporaryDirectory(prefix='hia-batch-source-lifecycle-', dir='/tmp')
        self.root = Path(self.temp.name)
        self.source, self.output = self.root/'actual-source', self.root/'actual-output'
        self.source.mkdir(); self.output.mkdir()
        material = {
            'tests/hia_native/exact-original-test.py': (HERE/'before'/SCOPES[scope]).read_bytes(),
            'scripts/fixture.py': b'# exact data fixture, never imported\n',
            'src/deep/original.rs': bytes(range(256))*257 + b'\0end',
            'native/full-byte-fixture.bin': bytes(range(256))*8192 + b'\0full-end',
        }
        for index, (name, raw) in enumerate(material.items()):
            p = self.source/name; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(raw)
            p.chmod((0o444,0o755,0o644,0o400)[index])
        outputs = {'native/data.bin': b'\0output'+bytes(range(256))*17,
                   'original/result.json': b'{"status":"fixture-only"}\n'}
        for name, raw in outputs.items():
            p = self.output/name; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(raw)
        (self.output/'processes.json').write_bytes(b'[]\n')
        self.baseline = {'source_sha256': {n:hashlib.sha256(b).hexdigest() for n,b in material.items()},
                         'artifact_sha256': {n:hashlib.sha256(b).hexdigest() for n,b in outputs.items()}}
        self.functions = exact_functions(scope, self.source, self.output, self.baseline)
        self.expected = SNAPSHOT(self.source)
        self.before = IDENTITIES(self.source, self.expected)
        self.identity = types.SimpleNamespace(source=self.source, expected=self.expected, source_files=self.before)
        self.original_bytes = material
        self.original_output = outputs

    def clone(self, destination):
        if self.scope == 'params':
            return self.functions['snapshot'](destination, self.baseline)
        return self.functions['snapshot'](destination)

    def close(self):
        self.temp.cleanup()

def stat_map(root, names):
    return {n: STAMP(os.stat(root/n, follow_symlinks=False)) for n in names}

class Lifecycle(unittest.TestCase):
    def exercise(self, scope):
        f = PrivateFixture(scope)
        row = {'scope': scope, 'variant': VARIANT, 'fields': FIELDS,
               'before': f.before, 'input_snapshot': f.expected, 'guard_status': 'NOT_REACHED'}
        OBSERVATIONS.append(row)
        try:
            with tempfile.TemporaryDirectory(prefix='private-snapshot-', dir=f.root) as td:
                source, output = f.clone(Path(td))
                row['during_original_source'] = stat_map(f.source, f.expected)
                row['during_clone_source'] = stat_map(source, f.expected)
                for name, raw in f.original_bytes.items():
                    self.assertEqual((source/name).read_bytes(), raw)
                for name, raw in f.original_output.items():
                    self.assertEqual((output/name).read_bytes(), raw)
                    self.assertEqual(os.stat(output/name).st_ino, os.stat(f.output/name).st_ino)
                    self.assertEqual(os.stat(f.output/name).st_nlink, 2)
                if scope == 'params':
                    self.assertEqual(os.stat(output/'processes.json').st_ino,
                                     os.stat(f.output/'processes.json').st_ino)
            row['after'] = IDENTITIES(f.source, f.expected)
            row['actual_changed_fields'] = {name:[field for field,a,b in zip(FIELDS,f.before[name],row['after'][name]) if a != b]
                                            for name in f.before if f.before[name] != row['after'][name]}
            self.assertEqual(SNAPSHOT(f.source), f.expected)
            row['complete_source_bytes_and_modes_equal'] = True
            try:
                GUARD(f.identity)
            except BaseException as error:
                row['guard_status'] = 'REJECT'
                row['error'] = {'type': type(error).__name__, 'message': str(error)}
                raise
            row['guard_status'] = 'PASS'
        finally:
            f.close()

    def test_params_source_identity_survives_fixture_lifecycle(self):
        self.exercise('params')

    def test_diff_source_identity_survives_fixture_lifecycle(self):
        self.exercise('diff')

class Boundaries(unittest.TestCase):
    def each(self, action):
        assert VARIANT == 'after'
        for scope in SCOPES:
            with self.subTest(scope=scope):
                f = PrivateFixture(scope)
                try: action(f)
                finally: f.close()

    def test_source_independent_and_output_hardlinked(self):
        def action(f):
            with tempfile.TemporaryDirectory(prefix='private-snapshot-', dir=f.root) as td:
                source, output = f.clone(Path(td))
                for name in f.expected:
                    self.assertNotEqual(os.stat(source/name).st_ino, os.stat(f.source/name).st_ino)
                    self.assertEqual(os.stat(source/name).st_nlink, 1)
                    self.assertEqual(os.stat(f.source/name).st_nlink, 1)
                for name in f.original_output:
                    self.assertEqual(os.stat(output/name).st_ino, os.stat(f.output/name).st_ino)
            GUARD(f.identity)
        self.each(action)

    def test_original_replace_isolates_copied_source_and_linked_output(self):
        def action(f):
            with tempfile.TemporaryDirectory(prefix='private-snapshot-', dir=f.root) as td:
                source, output = f.clone(Path(td))
                sn = next(iter(f.original_bytes)); on = next(iter(f.original_output))
                f.functions['replace'](source/sn, b'changed private source')
                f.functions['replace'](output/on, b'changed private output')
                self.assertEqual((f.source/sn).read_bytes(), f.original_bytes[sn])
                self.assertEqual((f.output/on).read_bytes(), f.original_output[on])
            GUARD(f.identity)
        self.each(action)

    def test_original_source_digest_assertion_still_refuses(self):
        def action(f):
            f.baseline['source_sha256'][next(iter(f.original_bytes))] = '00'*32
            with tempfile.TemporaryDirectory(prefix='private-snapshot-', dir=f.root) as td:
                with self.assertRaises(AssertionError): f.clone(Path(td))
            GUARD(f.identity)
        self.each(action)

    def test_same_bytes_inode_replacement_still_refuses(self):
        def action(f):
            name = next(iter(f.original_bytes)); p = f.source/name; old = os.stat(p)
            alternate = p.with_name('fresh-inode'); alternate.write_bytes(p.read_bytes())
            alternate.chmod(stat.S_IMODE(old.st_mode)); alternate.replace(p)
            self.assertEqual(SNAPSHOT(f.source), f.expected)
            with self.assertRaisesRegex(ValueError, '^original source member identity changed$'): GUARD(f.identity)
        self.each(action)

    def test_changed_source_bytes_still_refuse(self):
        def action(f):
            name = next(iter(f.original_bytes)); p = f.source/name
            p.chmod(0o600); p.write_bytes(p.read_bytes()+b'\nchanged')
            with self.assertRaisesRegex(ValueError, '^complete original source changed$'): GUARD(f.identity)
        self.each(action)

def main():
    global VARIANT
    parser = argparse.ArgumentParser()
    parser.add_argument('--variant', choices=['before','after'], required=True)
    parser.add_argument('--group', choices=['lifecycle','boundaries'], required=True)
    parser.add_argument('--observations', type=Path, required=True)
    args = parser.parse_args(); VARIANT = args.variant
    selected = Lifecycle if args.group == 'lifecycle' else Boundaries
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(selected))
    document = {'schema':'hia.runtime.batch-private-source-fixture-lifecycle.v1',
                'variant': VARIANT, 'group': args.group, 'tests': result.testsRun,
                'errors': len(result.errors), 'failures': len(result.failures), 'skipped': len(result.skipped),
                'observations': OBSERVATIONS,
                'native_rust_original_recipe_executed': False,
                'historical_job_eight_field_difference_inferred': False,
                'source_guard_scope':'two exact original source verification statements; complete original snapshot and identity functions',
                'full_profile_verify_claimed': False}
    with args.observations.open('x') as dest:
        json.dump(document, dest, indent=2, sort_keys=True); dest.write('\n')
    return 0 if result.wasSuccessful() else 1

if __name__ == '__main__':
    raise SystemExit(main())
