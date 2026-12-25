"""Freeze synthetic inputs and source only; this does not evaluate the gate."""
import ast
from collections import Counter
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
import time
import zipfile

sys.dont_write_bytecode = True
from generate import build, canonical
from fixtures import build as fixtures


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def dumped(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def put(path, value):
    raw = value if isinstance(value, bytes) else dumped(value)
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def main():
    started_cpu, started_wall = time.process_time(), time.monotonic()
    root = Path(__file__).resolve().parent
    compiler = root.parents[1] / 'runtime' / 'compiler_62649'
    sources = ['generate.py', 'reference.py', 'fixtures.py', 'core_reference.py',
               'qualify.py', 'run_once.py', 'prepare.py', 'MATHEMATICS.zh.md']
    for name in sources:
        if name.endswith('.py'): ast.parse((root / name).read_text(), filename=name)
    cores = {scale: build(scale) for scale in (2, 4, 8, 65536)}
    core_names = []
    for scale, core in cores.items():
        name = 'CORE_%d.json' % scale
        put(root / name, canonical(core)); core_names.append(name)
    mutated = copy.deepcopy(cores[65536])
    invalid = next(x for x in mutated['functions'][0]['blocks'][0]['ops'] if x['out'][0]['name'] == 'invalid')
    invalid['attrs']['value'] = 0
    put(root / 'NEGATIVE_invalid_return.json', canonical(mutated))
    mutated = copy.deepcopy(cores[65536])
    extension = next(x for x in mutated['functions'][0]['blocks'][0]['ops'] if x['out'][0]['name'] == 'extension')
    extension.update({'op': 'const', 'args': [], 'attrs': {'value': 1}})
    put(root / 'NEGATIVE_omitted_last_cell_clip.json', canonical(mutated))
    rows = fixtures()
    if len(rows) != 5680: raise ValueError('predeclared fixture count changed')
    put(root / 'FIXTURES.json', dumped(rows))
    protocol = {
        'schema': 'hepta-terminal-closed-cell-static-protocol-v1',
        'request_id': 'wsp25-7b12-terminal-closed-box-static-v1',
        'state': 'frozen_before_functional_verification',
        'scale': 65536, 'risk_multiplier': {'numerator': 5, 'denominator': 1},
        'cell_semantics': 'closed floor cell clipped at original domain endpoint',
        'domains': {'p': [0, 65536], 'fee': [0, 131072], 'eta': [0, 131072]},
        'outputs': {'0': 'strict STOP', '4': 'strict PUT', '5': 'strict CALL',
                    '6': 'ABSTAIN including equality', '7': 'invalid raw u64 domain'},
        'existing_profile_caps': {'max_Core_ops': 64, 'functions': 1, 'blocks': 1,
                                 'effects': 0, 'borrowed_buffers': 0},
        'actual_Core_ops': 59,
        'expected': {'fixtures': 5680, 'families': dict(sorted(Counter(x[-1] for x in rows).items())),
                     'static_verifier_calls': 6, 'negative_controls': 2,
                     'positive_Core_calls': 5680, 'positive_general_integer_calls': 5680,
                     'Fraction_extrema_calls': 5680, 'old_44_over_S_gate_calls': 5680,
                     'negative_Core_calls': 2, 'negative_general_integer_calls': 2},
        'negative_controls': [
            {'name': 'invalid_return', 'change': 'constant 7 -> 0', 'input': [65537, 0, 0],
             'expected_reference': 7, 'expected_mutant': 0},
            {'name': 'omitted_last_cell_clip', 'change': 'fee/eta farther-end extension always 1',
             'input': [32768, 65537, 131072], 'expected_reference': 0, 'expected_mutant': 6}],
        'qualification': {
            'paths': ['explicit Core primitive interpreter', 'general L/R integer closed-box formula',
                      'exact Fraction original hinge function at all box extrema and piecewise kinks'],
            'constraints': ['all three actions equal on every fixture', 'strict STOP/TRADE disjoint',
                            'legal selected intermediates satisfy exact integer bounds',
                            'old 44/S strict certifications retained', 'both fixed negative controls detected'],
            'fixed_prng_seed': 0x7B122025, 'new_entropy_draws': 0,
            'official_static_entry': 'hepta.hia_program.verify_program',
            'native_admission_selector': 'reject if configured; never unset or bypass',
            'bytecode': 'fresh private pycache prefix, bytecode writes disabled before compiler import'},
        'resources': {'backend': 'local isolated CPU, synthetic/static-only small task',
                      'child_CPU_soft_hard_seconds': [18, 20], 'child_wall_seconds': 25,
                      'outer_wall_seconds': 30, 'address_space_bytes': 1073741824,
                      'automatic_retries': 0},
        'failure': 'single attempt, durable pre-dispatch intent and 64-fixture bounded checkpoints; partial is never qualified',
        'acceptance': 'exit0 plus identical completed RESULT/SUMMARY, all 5680 detail rows/hash, all 6 static calls and 2 controls',
        'scope': {'native_calls': 0, 'new_compilation': 0, 'SMT_calls': 0, 'model_calls': 0,
                  'DP_calls': 0, 'gradient_calls': 0, 'new_worlds': 0, 'weight_edits': 0,
                  'production_or_live_admission': False},
        'limitations': ['finite qualification supplements the analytic sign proof',
                        'D/2 is terminal trade advantage; score extension is only a sign certificate',
                        'no Belief accuracy or end-to-end quality assertion',
                        'no machine-code refinement or live admission in this phase']}
    put(root / 'PROTOCOL.json', protocol)
    plan = {'schema': 'hepta-closed-cell-structural-plan-v1', 'actual_Core_ops': 59,
            'opcodes': dict(sorted(Counter(x['op'] for x in cores[65536]['functions'][0]['blocks'][0]['ops']).items())),
            'maximum_legal_score': 27 * 65536**2, 'maximum_legal_score_strict_power_of_two': 37,
            'functional_evaluations_already_executed': 0, 'official_static_calls_already_executed': 0,
            'native_solver_model_DP_calls_already_executed': [0, 0, 0, 0]}
    put(root / 'STATIC_PLAN.json', plan)
    names = sources + core_names + ['NEGATIVE_invalid_return.json', 'NEGATIVE_omitted_last_cell_clip.json',
                                    'FIXTURES.json', 'PROTOCOL.json', 'STATIC_PLAN.json']
    compiler_files = {str(p.relative_to(compiler)): pin(p.read_bytes())
                      for p in sorted((compiler / 'hepta').rglob('*.py'))}
    if not compiler_files: raise ValueError('original verifier closure unavailable')
    freeze = {'schema': 'hepta-terminal-closed-cell-source-freeze-v1',
              'files': {name: pin((root / name).read_bytes()) for name in sorted(names)},
              'compiler_root': str(compiler), 'compiler_files': compiler_files,
              'environment': {'python': platform.python_version(), 'executable': sys.executable,
                              'byteorder': sys.byteorder},
              'functional_evaluations_already_executed': 0}
    put(root / 'SOURCE_FREEZE.json', freeze)
    archive = root / 'Hepta_Terminal_Closed_Cell_Source_Freeze_20261225_7b12.zip'
    with archive.open('xb') as stream:
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as output:
            for name in sorted(names + ['SOURCE_FREEZE.json']):
                info = zipfile.ZipInfo(name, (2026, 12, 25, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o600 << 16
                output.writestr(info, (root / name).read_bytes())
        stream.flush(); os.fsync(stream.fileno())
    receipt = {'schema': 'hepta-terminal-closed-cell-build-receipt-v1',
               'source_freeze': pin((root / 'SOURCE_FREEZE.json').read_bytes()),
               'protocol': pin((root / 'PROTOCOL.json').read_bytes()),
               'core_Q16': pin((root / 'CORE_65536.json').read_bytes()),
               'archive': {'name': archive.name, **pin(archive.read_bytes())},
               'compiler_source_files': len(compiler_files),
               'compiler_source_bytes': sum(x['bytes'] for x in compiler_files.values()),
               'CPU_seconds': time.process_time() - started_cpu,
               'wall_seconds': time.monotonic() - started_wall,
               'functional_evaluations': 0, 'official_static_verifications': 0,
               'native_solver_model_DP_calls': [0, 0, 0, 0]}
    put(root / 'BUILD_RECEIPT.json', receipt)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
