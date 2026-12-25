"""Freeze the proposed round. Parses ASTs but never calls Solver.check."""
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
from run import json_bytes, reuse_obligations


def pin(raw):
    return {'bytes': len(raw), 'sha256': sha(raw)}


def write(name, value):
    with (ROOT / name).open('xb') as f:
        f.write(json_bytes(value))


def main():
    cpu, wall = time.process_time(), time.monotonic()
    for path in ROOT.glob('*.py'):
        ast.parse(path.read_text(), filename=str(path))
    copy = json.loads((ROOT / 'subjects/COPY_RECEIPT.json').read_text())
    for name, expected in copy['files'].items():
        if pin((ROOT / 'subjects' / name).read_bytes()) != expected:
            raise ValueError('copied subject changed')
    ds = declarations()
    subjects = {case: Subject(ROOT / 'subjects', case, ds) for case in CASES}
    common = []
    for case, subject in subjects.items():
        pairs = subject.concrete_pairs()
        identities = [(name, fingerprint(left), fingerprint(right)) for name, left, right in pairs]
        if common and identities != common:
            raise ValueError('proposed shared lemmas differ')
        common = identities
        if any(nonlinear_count(z3.Not(left == right)) for _, left, right in pairs):
            raise ValueError('proposed lemma is nonlinear')
    reused = reuse_obligations(ROOT / 'subjects')
    binding_digest = hashlib.sha256()
    solver_files = {}
    for path in sorted((DEPS / 'z3').glob('*.py')):
        raw = path.read_bytes()
        binding_digest.update(path.name.encode() + b'\0' + raw + b'\0')
        solver_files[str(path.relative_to(DEPS))] = pin(raw)
    library = DEPS / 'z3/lib/libz3.so'
    solver_files[str(library.relative_to(DEPS))] = pin(library.read_bytes())
    current_solver = {'name': 'Z3', 'version': z3.get_version_string(), 'binding_sha256': binding_digest.hexdigest(), 'library_sha256': sha(library.read_bytes())}
    if any(row['solver'] != current_solver for row in reused.values()):
        raise ValueError('historical Z3 implementation is not the current one')
    protocol = {
        'schema': 'hepta-terminal-compositional-proof-protocol-v1',
        'request': 'wsp25-7b12-terminal-lemma-proof-v1',
        'case_order': list(CASES),
        'original_query_sha256': {case: sha(subject.raw) for case, subject in subjects.items()},
        'original_ABI_assumptions': {case: [fingerprint(x) for x in subject.assumptions] for case, subject in subjects.items()},
        'common_concrete_lemma_order': [row[0] for row in common],
        'common_concrete_pairs': common,
        'lemma_timeout_ms': 2000, 'final_timeout_ms': 15000,
        'maximum_ring_lemmas': 6,
        'maximum_solver_checks': 16,
        'maximum_solver_timeout_sum_seconds': 71,
        'process_CPU_soft_seconds': 85, 'process_CPU_hard_seconds': 90,
        'process_wall_signal_seconds': 115, 'outer_wall_hard_seconds': 120,
        'process_AS_bytes': 2147483648,
        'one_round_only': True, 'solver_version': current_solver['version'],
        'solver_identity': current_solver,
        'lemma_scope': 'unconditional equality over every 64-bit word; no ABI assumptions added',
        'rewrite_authorization': 'UNSAT of each lemma negation; exact AST substitution only after proof; abstract instantiations must reproduce the concrete expressions exactly',
        'ring_rewrite_scope': 'equality modulo 2^64 only; no movement of terms across unsigned inequalities',
        'negative_controls': 'same rules, timeouts and order; SAT model must satisfy the original four assertions and show original Core/machine return mismatch',
        'reuse': 'four prior completed obligations by exact query hash, image/Core/source/solver identity; zero new checks of those obligations',
        'fail_closed': 'an unproved lemma is never applied; unknown final obligations stay unknown; no solver or source retry',
        'not_changed': ['original files', 'shared compiler', 'ABI assumptions', 'all-input domain', 'machine object and ELF', 'historical UNKNOWN results', 'live admission state'],
        'new_science': {'Actor_calls': 0, 'DP_calls': 0, 'gradient_steps': 0, 'new_worlds': 0, 'native_execution_calls': 0},
    }
    write('PROTOCOL.json', protocol)
    write('PREPARATION.json', {
        'schema': 'hepta-terminal-lemma-parser-preparation-v1', 'complete': True,
        'three_queries_parsed': 3, 'source_files_parsed': len(list(ROOT.glob('*.py'))),
        'six_pairs_identical_across_all_cases': True,
        'proposed_lemma_variable_products': 0, 'original_subject_files_verified': len(copy['files']),
        'historical_solver_identity_exact_match': True,
        'new_solver_checks': 0, 'rewrites_applied': 0, 'new_native_calls': 0,
        'CPU_seconds': time.process_time() - cpu, 'wall_seconds': time.monotonic() - wall,
    })
    names = ['PROTOCOL.json', 'PREPARATION.json', 'MATHEMATICS.zh.md', 'sexpr.py', 'congruence.py', 'run.py', 'prepare.py']
    names += [str(path.relative_to(ROOT)) for path in sorted((ROOT / 'subjects').rglob('*')) if path.is_file()]
    freeze = {'schema': 'hepta-terminal-lemma-source-freeze-v1', 'files': {name: pin((ROOT / name).read_bytes()) for name in names}, 'solver_files': solver_files, 'new_solver_checks': 0}
    write('SOURCE_FREEZE.json', freeze)
    archive = ROOT / 'SOURCE_AND_SUBJECT_FROZEN.private.zip'
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name in names + ['SOURCE_FREEZE.json']:
            z.writestr(name, (ROOT / name).read_bytes())
    write('BUILD_RECEIPT.json', {'schema': 'hepta-terminal-lemma-build-receipt-v1', 'archive': pin(archive.read_bytes()), 'protocol': pin((ROOT / 'PROTOCOL.json').read_bytes()), 'freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()), 'source_files': len(names) + 1, 'new_solver_checks': 0})
    print(json.dumps({'archive': pin(archive.read_bytes()), 'protocol_sha256': sha((ROOT / 'PROTOCOL.json').read_bytes()), 'new_solver_checks': 0}, sort_keys=True))


if __name__ == '__main__':
    main()
