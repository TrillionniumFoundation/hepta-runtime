#!/usr/bin/env python3
"""Derive two source-fixture-only successors with exact full-file inverses."""
import ast
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORIGINAL = HERE.parent / 'runtime-v2-batch-original-independent-v1/source'
FILES = {
    'tests/hia_native/test_batch_edit_params_original_evidence.py':
        ('89f31c919d094d8ed5a03291a3802819ced62387', 10488,
         '2608489ee9533c0ea9062d6904559c3841205c25b1d3a9b30679d97c3ce21307'),
    'tests/hia_native/test_batch_diff_original_evidence.py':
        ('2f459711e18d75a4d8fedc73cdf76e5b6feda9a9', 11552,
         '76e50dce406e841f57793f4a96ac49085069f3bad1e0297d28a5a2c31a5f8cf3'),
}
OLD = '            new.parent.mkdir(parents=True,exist_ok=True);os.link(old,new)\n'
NEW = ('            new.parent.mkdir(parents=True,exist_ok=True)\n'
       "            if namespace=='source':shutil.copyfile(old,new)\n"
       '            else:os.link(old,new)\n')

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def main():
    rows = []
    for relative, expected in FILES.items():
        before = (ORIGINAL / relative).read_bytes()
        bp = pin(before)
        assert (bp['git_blob'], bp['bytes'], bp['sha256']) == expected
        old = before.decode()
        edits = [(OLD, NEW)]
        if relative.endswith('test_batch_diff_original_evidence.py'):
            edits.append(('    # All snapshots are private hard links. Never mutate a shared inode.\n',
                          '    # Snapshots may contain private hard links. Never mutate a shared inode.\n'))
        after = old
        for first, last in edits:
            assert after.count(first) == 1
            after = after.replace(first, last, 1)
        inverse = after
        for first, last in reversed(edits):
            assert inverse.count(last) == 1
            inverse = inverse.replace(last, first, 1)
        assert inverse.encode() == before
        old_tree, new_tree = ast.parse(old), ast.parse(after)
        old_class = next(x for x in old_tree.body if isinstance(x, ast.ClassDef) and x.name == 'EvidenceTests')
        new_class = next(x for x in new_tree.body if isinstance(x, ast.ClassDef) and x.name == 'EvidenceTests')
        assert ast.get_source_segment(old, old_class) == ast.get_source_segment(after, new_class)
        unchanged = []
        for original in old_tree.body:
            if isinstance(original, (ast.FunctionDef, ast.ClassDef)) and original.name != 'snapshot':
                actual = next(x for x in new_tree.body if type(x) is type(original) and x.name == original.name)
                assert ast.dump(original, include_attributes=False) == ast.dump(actual, include_attributes=False)
                unchanged.append(original.name)
        for name in ('WORKER',):
            a = next(x for x in old_tree.body if isinstance(x, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in x.targets))
            b = next(x for x in new_tree.body if isinstance(x, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in x.targets))
            assert ast.get_source_segment(old, a) == ast.get_source_segment(after, b)
        for folder, raw in [('before', before), ('after', after.encode())]:
            target = HERE / folder / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as stream:
                stream.write(raw)
        rows.append({'path': relative, 'before': bp, 'after': pin(after.encode()),
                     'edits': [{'before': a, 'after': b} for a, b in edits],
                     'whole_inverse_equal': True, 'unchanged_original_class_body': 'EvidenceTests',
                     'unchanged_other_definitions_ast': unchanged,
                     'unchanged_worker_full_bytes': True, 'original_refusals': 12,
                     'original_relocations': 2, 'original_timeout_seconds': 180,
                     'original_full_suite_executed_here': False})
    report = {'schema': 'hia.runtime.batch-source-fixture-copy-successor.v1',
              'rows': rows, 'original_guard_changed': False,
              'scope': 'copy source fixtures; keep original output hardlinks and all original assertions',
              'native_rust_or_original_gate_executed': False}
    raw = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
    (HERE / 'exact-successor.json').write_bytes(raw)
    print(json.dumps({'report': pin(raw), 'products': [{k:r[k] for k in ('path','before','after')} for r in rows]}, sort_keys=True))

if __name__ == '__main__':
    main()
