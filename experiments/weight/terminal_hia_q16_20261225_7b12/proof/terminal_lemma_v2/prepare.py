"""Freeze the explicit v2 revision without invoking any solver check."""
import ast
import hashlib
import json
from pathlib import Path
import sys
import time
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
DEPS = Path('/tmp/hia-audit-cd368ef5a249/deps')
sys.path.insert(0, str(DEPS))
import z3
from congruence import CASES, Subject, declarations, fingerprint, nonlinear_count, sha
from engine import json_bytes, reuse_obligations
from run import generic_rules, load_proved_v1


def pin(raw):
    return {'bytes': len(raw), 'sha256': sha(raw)}


def write(name, value):
    with (ROOT / name).open('xb') as f:
        f.write(json_bytes(value))


def main():
    cpu, wall = time.process_time(), time.monotonic()
    for path in ROOT.glob('*.py'):
        ast.parse(path.read_text(), filename=str(path))
    copied = json.loads((ROOT / 'subjects/COPY_RECEIPT.json').read_text())
    for name, expected in copied['files'].items():
        if pin((ROOT / 'subjects' / name).read_bytes()) != expected:
            raise ValueError('original subject changed')
    ds = declarations()
    subjects = {case: Subject(ROOT / 'subjects', case, ds) for case in CASES}
    pairs = subjects['positive'].concrete_pairs()
    for subject in subjects.values():
        if [(n, fingerprint(l), fingerprint(r)) for n, l, r in subject.concrete_pairs()] != [(n, fingerprint(l), fingerprint(r)) for n, l, r in pairs]:
            raise ValueError('reused word pairs differ')
    new_rules = generic_rules()
    if any(nonlinear_count(z3.Not(left == right)) for left, right, _ in new_rules.values()):
        raise ValueError('new word lemma contains variable product')
    reused = reuse_obligations(ROOT / 'subjects')
    digest = hashlib.sha256(); solver_files = {}
    for path in sorted((DEPS / 'z3').glob('*.py')):
        raw = path.read_bytes(); digest.update(path.name.encode() + b'\0' + raw + b'\0')
        solver_files[str(path.relative_to(DEPS))] = pin(raw)
    library = DEPS / 'z3/lib/libz3.so'
    solver_files[str(library.relative_to(DEPS))] = pin(library.read_bytes())
    identity = {'name': 'Z3', 'version': z3.get_version_string(), 'binding_sha256': digest.hexdigest(), 'library_sha256': sha(library.read_bytes())}
    if any(row['solver'] != identity for row in reused.values()):
        raise ValueError('historical solver implementation changed')
    protocol = {
        'schema': 'hepta-terminal-compositional-proof-protocol-v2',
        'request': 'wsp25-7b12-terminal-lemma-proof-v2',
        'explicit_predecessor': 'terminal_lemma_v1: seven UNSAT, first ring UNKNOWN; no final queries',
        'case_order': list(CASES),
        'original_query_sha256': {case: sha(subject.raw) for case, subject in subjects.items()},
        'original_ABI_assumptions': {case: [fingerprint(x) for x in subject.assumptions] for case, subject in subjects.items()},
        'reused_v1_lemmas': 7,
        'new_generic_lemma_order': list(new_rules),
        'stop_lemma_order': ['forward', 'backward'],
        'stop_scope': 'four whole word atoms; equality of modular sums only; each direction separately UNSAT before equality use',
        'new_lemma_strategy': 'Z3 Then(simplify, solve-eqs, smt), same pinned implementation',
        'final_strategy': 'Z3 Solver, same pinned implementation',
        'lemma_timeout_ms': 2000, 'final_timeout_ms': 15000,
        'maximum_new_solver_checks': 9, 'maximum_solver_timeout_sum_seconds': 57,
        'process_CPU_soft_seconds': 85, 'process_CPU_hard_seconds': 90,
        'process_wall_signal_seconds': 115, 'outer_wall_hard_seconds': 120,
        'process_AS_bytes': 2147483648, 'one_round_only': True,
        'solver_version': identity['version'], 'solver_identity': identity,
        'rewrite_authorization': 'prior or new unconditional UNSAT plus exact AST instantiation; no unproved rewrite',
        'negative_controls': 'same original input domain, rules and budgets; SAT witness reevaluated in all four original assertions',
        'not_changed': ['original subjects', 'shared compiler', 'ABI assumptions', 'all-input domain', 'object and ELF', 'v1 UNKNOWN', 'historical UNKNOWN', 'live admission state'],
        'new_model_DP_gradient_world_native_calls': [0, 0, 0, 0, 0],
    }
    write('PROTOCOL.json', protocol)
    old, _ = load_proved_v1(ROOT, pairs)
    write('PREPARATION.json', {
        'schema': 'hepta-terminal-lemma-parser-preparation-v2', 'complete': True,
        'original_queries_parsed': 3, 'reused_unconditional_UNSAT_receipts_verified': len(old),
        'original_files_verified': len(copied['files']), 'new_lemma_variable_products': 0,
        'new_solver_checks': 0, 'original_goal_rewrites_applied': 0, 'new_native_calls': 0,
        'CPU_seconds': time.process_time() - cpu, 'wall_seconds': time.monotonic() - wall,
    })
    names = ['PROTOCOL.json', 'PREPARATION.json', 'MATHEMATICS.zh.md', 'INHERITANCE.json', 'sexpr.py', 'congruence.py', 'engine.py', 'run.py', 'prepare.py']
    for directory in ['subjects', 'reused_v1']:
        names += [str(path.relative_to(ROOT)) for path in sorted((ROOT / directory).rglob('*')) if path.is_file()]
    freeze = {'schema': 'hepta-terminal-lemma-source-freeze-v2', 'files': {name: pin((ROOT / name).read_bytes()) for name in names}, 'solver_files': solver_files, 'new_solver_checks': 0}
    write('SOURCE_FREEZE.json', freeze)
    archive = ROOT / 'SOURCE_AND_SUBJECT_FROZEN.private.zip'
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name in names + ['SOURCE_FREEZE.json']:
            z.writestr(name, (ROOT / name).read_bytes())
    write('BUILD_RECEIPT.json', {'schema': 'hepta-terminal-lemma-build-receipt-v2', 'archive': pin(archive.read_bytes()), 'protocol': pin((ROOT / 'PROTOCOL.json').read_bytes()), 'freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()), 'source_files': len(names) + 1, 'new_solver_checks': 0})
    print(json.dumps({'archive': pin(archive.read_bytes()), 'protocol_sha256': sha((ROOT / 'PROTOCOL.json').read_bytes()), 'new_solver_checks': 0}, sort_keys=True))


if __name__ == '__main__':
    main()
