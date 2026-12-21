"""Freeze fixed synthetic definitions and host-only budgets, without evaluating a head."""
from pathlib import Path
import ast
import hashlib
import json
import os
import platform
import sys
import time

ROOT = Path(__file__).resolve().parent


def pin(path):
    data = path.read_bytes()
    return {'path': str(path.resolve()), 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def write(path, obj):
    raw = (json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':')) + '\n').encode()
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return pin(path)


def main():
    started_cpu, started_wall = time.process_time(), time.monotonic()
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or len(sys.argv) != 1:
        raise RuntimeError('isolated, unoptimized -I -S only')
    target = ROOT / 'HOST_PREPARATION_PROTOCOL.json'
    if target.exists() or (ROOT / 'SYNTHETIC_CASE_TABLE.json').exists():
        raise FileExistsError('frozen host preparation already exists')
    sources = sorted((ROOT / 'source').glob('*.py'))
    for path in sources:
        ast.parse(path.read_bytes(), filename=str(path))
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT / 'source'))
    from head_cases import build_cases
    cases = build_cases()
    counts = {'cases': len(cases), 'valid_cases': sum(x['expected_status'] == 0 for x in cases),
              'refused_cases': sum(x['expected_status'] != 0 for x in cases),
              'valid_rows': sum(len(x['rows']) for x in cases if x['expected_status'] == 0)}
    table = write(ROOT / 'SYNTHETIC_CASE_TABLE.json', {'schema': 'hepta.exact-q147-head.synthetic-table.v1',
        'actual_parameter_or_feature_inputs': False, 'counts': counts, 'cases': cases})
    origin = json.loads((ROOT / 'SOURCE_ORIGINS.json').read_text())
    paths = sources + [ROOT/'qualify_host_once.py', ROOT/'freeze_host_preparation_once.py',
                      ROOT/'MATH_ABI_AND_SCOPE_ZH.md', ROOT/'SOURCE_ORIGINS.json', ROOT/'SYNTHETIC_CASE_TABLE.json']
    protocol = {'schema': 'hepta.exact-q147-head.host-preparation.v1',
        'execution_key': 'wsp4f65-exact-q147-head-synthetic-host-20261221-v1',
        'source_and_input_pins': [pin(path) for path in paths],
        'python_executable': pin(Path(sys.executable).resolve()),
        'upstream_semantics': origin['upstream_semantics'], 'expected_counts': counts,
        'primitive_cases': {'product_pairs': 63, 'shifted_products': 882,
                            'wide_add_subtract': 128, 'signed_comparisons': 144},
        'cpu': sorted(os.sched_getaffinity(0))[-1],
        'observed_host': {'python': sys.version, 'machine': platform.machine(), 'platform': platform.platform(),
                          'available_cpus': sorted(os.sched_getaffinity(0))},
        'budget': {'CPU_soft_hard_seconds': 30, 'AS_bytes': 536870912, 'file_bytes': 16777216,
                   'nice_increment': 15, 'symbolic_generation_calls': 1,
                   'maximum_fraction_products': counts['valid_rows']*147,
                   'maximum_shadow_u64_small_products': counts['valid_rows']*147*2,
                   'compiler_calls': 0, 'assembler_calls': 0, 'native_calls': 0,
                   'new_parameter_candidates': 0, 'actual_model_or_feature_reads': 0},
        'failure_policy': 'create-only key, no retry; partial intent/completion and output retained; no native inference',
        'preparation': {'synthetic_case_table_constructions': 1, 'reference_calls': 0,
                        'CPU_seconds_before_protocol_write': time.process_time()-started_cpu,
                        'wall_seconds_before_protocol_write': time.monotonic()-started_wall}}
    final = write(target, protocol)
    receipt = {'protocol': final, 'table': table, 'expected_counts': counts,
               'source_pins': len(paths), 'CPU_seconds': time.process_time()-started_cpu,
               'wall_seconds': time.monotonic()-started_wall, 'new_scientific_or_native_calls': 0}
    write(ROOT / 'HOST_PREPARATION_FREEZE_RECEIPT.json', receipt)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
