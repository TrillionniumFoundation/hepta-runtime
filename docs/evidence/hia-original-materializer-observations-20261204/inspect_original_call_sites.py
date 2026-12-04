#!/usr/bin/env python3
"""Read source bytes and ASTs only; never import or execute the inspected source."""
from pathlib import Path
import argparse
import ast
import hashlib
import json
import stat

PREFIX = 'tests/hia_native/historical_public58/'
RUNTIME = '0a7727ea05da105dc13269b87c437d8f38c682f3'
READBACK_SHA256 = 'ffbc98ef3de801403f5a95f7f3deca2e136b8a0de2d662b2dd829060dd3936d4'
ROWS = (
    ('.github/scripts/hia_native_prepare.py', 'normalize_source', 'verify_source_map', 3, 2, 0),
    (PREFIX + 'inode_source_projection.py', 'project', 'verify', 3, 2, 0),
    (PREFIX + 'workflow_source_projection.py', 'normalize', 'verify_normalized', 3, 2, 0),
    (PREFIX + 'upload_projection.py', 'project', 'verify', 3, 4, 1),
    (PREFIX + 'public_routes_projection.py', 'project', 'verify', 3, 4, 1),
    (PREFIX + 'writer_projection.py', 'project', 'verify', 3, 2, 1),
    (PREFIX + 'current_projection.py', 'project', 'verify', 3, 2, 1),
)


def pin(raw, mode):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(),
            'mode': mode}


def calls(function, name):
    return sorted(node.lineno for node in ast.walk(function)
                  if isinstance(node, ast.Call)
                  and ((isinstance(node.func, ast.Name) and node.func.id == name)
                       or (isinstance(node.func, ast.Attribute) and node.func.attr == name)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    authority_raw = (args.source / 'STATIC-SOURCE-READBACK-v3.json').read_bytes()
    assert hashlib.sha256(authority_raw).hexdigest() == READBACK_SHA256
    authority = json.loads(authority_raw)
    assert authority['runtime'] == RUNTIME and authority['native_product_calls'] == 0
    result_rows, captured = [], {}
    for name, producer, verifier, expected_before, expected_after, internal_verify in ROWS:
        path = args.source / name
        before = path.stat()
        raw = path.read_bytes()
        after = path.stat()
        assert (before.st_dev, before.st_ino, before.st_mode, before.st_size,
                before.st_mtime_ns, before.st_ctime_ns) == (
                    after.st_dev, after.st_ino, after.st_mode, after.st_size,
                    after.st_mtime_ns, after.st_ctime_ns)
        actual = pin(raw, stat.S_IMODE(before.st_mode))
        assert actual == authority['selected'][name], name
        tree = ast.parse(raw)
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        first, last = functions[producer], functions[verifier]
        first_calls, last_calls = calls(first, 'snapshot'), calls(last, 'snapshot')
        internal = calls(first, verifier)
        assert len(first_calls) == expected_before and len(last_calls) == expected_after
        assert len(internal) == internal_verify
        total = len(first_calls) + (1 + len(internal)) * len(last_calls)
        result_rows.append({'path': name, 'source': actual,
            'producer': {'name': producer, 'start_line': first.lineno, 'end_line': first.end_lineno,
                         'snapshot_call_lines': first_calls, 'internal_verify_call_lines': internal},
            'verifier': {'name': verifier, 'start_line': last.lineno, 'end_line': last.end_lineno,
                         'snapshot_call_lines': last_calls},
            'successful_chain_external_verifier_invocations': 1,
            'derived_explicit_snapshot_invocations': total})
        captured[name] = (raw, before)
    assert sum(row['derived_explicit_snapshot_invocations'] for row in result_rows) == 51
    extra_name = PREFIX + 'materialize.py'
    extra_path = args.source / extra_name
    extra_before = extra_path.stat()
    raw = extra_path.read_bytes()
    assert pin(raw, stat.S_IMODE(extra_before.st_mode)) == authority['selected'][extra_name]
    captured[extra_name] = (raw, extra_before)
    tree = ast.parse(raw)
    historical = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == 'historical_main')
    complete_pin_comprehensions = sorted(
        node.lineno for node in ast.walk(historical)
        if isinstance(node, ast.DictComp) and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Name) and node.value.func.id == 'pin')
    assert len(complete_pin_comprehensions) == 3
    for name, (initial, before) in captured.items():
        path = args.source / name
        current = path.stat()
        assert path.read_bytes() == initial
        assert (before.st_dev, before.st_ino, before.st_mode, before.st_size,
                before.st_mtime_ns, before.st_ctime_ns) == (
                    current.st_dev, current.st_ino, current.st_mode, current.st_size,
                    current.st_mtime_ns, current.st_ctime_ns)
    result = {'schema': 'hepta.runtime.materializer.static-call-sites.v1', 'runtime': RUNTIME,
        'source_readback_sha256': READBACK_SHA256, 'source_manifest_sha256': authority['source_manifest_sha256'],
        'scope': 'Whole pinned source and AST read only. These are successful-path static expansions, not runtime counts or timing measurements.',
        'materializer_or_projection_executions': 0, 'native_product_calls': 0, 'model_calls': 0,
        'rows': result_rows, 'derived_explicit_snapshot_invocations': 51,
        'additional_historical_full_pin_passes': {'path': extra_name,
            'source': authority['selected'][extra_name], 'function': 'historical_main',
            'dict_comprehension_lines': complete_pin_comprehensions, 'count': 3},
        'not_counted': ['copy-loop full source reads', 'all current and retained admit captures',
                        'all admit terminal readbacks', 'recipe and batch projection or verification reads',
                        'metadata and source-reference reads'],
        'original_full_gates_executed': False, 'performance_improvement_claimed': False,
        'all_inspected_source_bytes_modes_and_identity_unchanged': True}
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'snapshot_invocations_static': 51, 'historical_full_pin_passes_static': 3,
                      'materializer_executions': 0, 'source_unchanged': True}, sort_keys=True))


if __name__ == '__main__':
    main()
