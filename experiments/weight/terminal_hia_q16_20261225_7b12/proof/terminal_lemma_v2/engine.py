"""One bounded proof round, with durable intent before every solver check."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time

sys.dont_write_bytecode = True
DEPS = Path('/tmp/hia-audit-cd368ef5a249/deps')
sys.path.insert(0, str(DEPS))
import z3
from congruence import CASES, QUERY, Subject, declarations, exact_substitute, fingerprint, nonlinear_count, occurrence_count, sha, strict_proposal


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + '\n').encode()


def checked_inputs(root):
    protocol = json.loads((root / 'PROTOCOL.json').read_text())
    freeze = json.loads((root / 'SOURCE_FREEZE.json').read_text())
    for name, pin in freeze['files'].items():
        raw = (root / name).read_bytes()
        if len(raw) != pin['bytes'] or sha(raw) != pin['sha256']:
            raise ValueError('frozen source or subject mismatch: ' + name)
    for name, pin in freeze['solver_files'].items():
        raw = (DEPS / name).read_bytes()
        if len(raw) != pin['bytes'] or sha(raw) != pin['sha256']:
            raise ValueError('solver file mismatch: ' + name)
    if z3.get_version_string() != protocol['solver_version']:
        raise ValueError('solver version mismatch')
    return protocol, freeze


class DurableRound:
    def __init__(self, target, protocol_sha):
        target.mkdir(mode=0o700)
        self.target = target
        self.wall_start, self.cpu_start = time.monotonic(), time.process_time()
        self.sequence = 0
        self.data = {
            'schema': 'hepta-terminal-compositional-proof-round-v2',
            'protocol_sha256': protocol_sha, 'round_completed': False,
            'expected_outcomes_all_match': False, 'positive_refinement_proved': False,
            'solver_checks_started': 0, 'solver_checks_completed': 0,
            'active_solver_check_bound': [0, 0], 'active': None,
            'lemmas': [], 'cases': [], 'transformations': [],
            'new_native_calls': 0, 'new_compiler_calls': 0,
            'new_model_calls': 0, 'new_worlds': 0,
            'original_results_unchanged': True,
            'live_admission_performed': False,
        }
        self.put('START.json', self.data)
        self.snapshot()

    def fsync_directory(self):
        fd = os.open(self.target, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def put(self, name, value):
        raw = value if isinstance(value, bytes) else json_bytes(value)
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError('individual evidence file bound')
        with (self.target / name).open('xb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        self.fsync_directory()
        return {'name': name, 'bytes': len(raw), 'sha256': sha(raw)}

    def snapshot(self):
        self.data['CPU_seconds'] = time.process_time() - self.cpu_start
        self.data['wall_seconds'] = time.monotonic() - self.wall_start
        name = f'.SUMMARY.{self.sequence:04d}.json'
        self.sequence += 1
        self.put(name, self.data)
        os.replace(self.target / name, self.target / 'SUMMARY.json')
        self.fsync_directory()

    def check(self, name, goal, assumptions, timeout_ms, strategy="solver"):
        if time.process_time() - self.cpu_start > 82 or time.monotonic() - self.wall_start > 112:
            raise TimeoutError('round reserve reached before dispatch')
        solver = z3.Then("simplify", "solve-eqs", "smt").solver() if strategy == "lemma" else z3.Solver()
        solver.set(timeout=timeout_ms, random_seed=0)
        solver.add(*assumptions, goal)
        query_pin = self.put(name + '.smt2', solver.to_smt2().encode())
        record = {
            'name': name, 'query': query_pin, 'goal_sha256': fingerprint(goal),
            'assumption_sha256': [fingerprint(x) for x in assumptions],
            'timeout_ms': timeout_ms, 'result': 'not_returned', 'solver_strategy': strategy,
            'nonlinear_variable_products': nonlinear_count(goal),
        }
        self.put(name + '.INTENT.json', record)
        self.data['active'] = name
        self.data['active_solver_check_bound'] = [0, 1]
        self.data['solver_checks_started'] += 1
        self.snapshot()
        cpu, wall = time.process_time(), time.monotonic()
        answer = solver.check()
        record.update(result=str(answer), CPU_seconds=time.process_time() - cpu, wall_seconds=time.monotonic() - wall)
        record['reason_unknown'] = solver.reason_unknown() if answer == z3.unknown else None
        self.put(name + '.RESULT.json', record)
        self.data['solver_checks_completed'] += 1
        self.data['active_solver_check_bound'] = [0, 0]
        self.data['active'] = None
        self.snapshot()
        return record, solver


def reuse_obligations(subject_root):
    records = {}
    for case in CASES:
        report = json.loads((subject_root / (case + '.result.json')).read_text())['validation']
        for field, filename in [('core_sha256', case + '.core.json'), ('object_sha256', 'program.o'), ('final_image_sha256', 'program.so')]:
            if report['subject'][field] != sha((subject_root / filename).read_bytes()):
                raise ValueError('old report subject binding')
        old = report['obligations'][:4]
        if len(old) != 4 or [item['result'] for item in old] != ['sat', 'unsat', 'unsat', 'unsat']:
            raise ValueError('old obligations incomplete')
        for item in old:
            if item['query_sha256'] != sha((subject_root / (case + '_queries') / item['query_file']).read_bytes()):
                raise ValueError('old query binding')
        records[case] = {
            'source_report_sha256': sha((subject_root / (case + '.result.json')).read_bytes()),
            'subject': report['subject'], 'image_binding': report['image_binding'],
            'checker': report['checker']['name'], 'solver': report['solver'],
            'source_identity': report['source_identity'], 'assumptions': report['assumptions'],
            'reused_obligations': old, 'original_final_obligation': report['obligations'][4],
            'new_solver_calls_for_reused_obligations': 0,
        }
    base = records[CASES[0]]
    for record in records.values():
        if record['source_identity'] != base['source_identity'] or record['image_binding'] != base['image_binding']:
            raise ValueError('old shared implementation or image identity differs')
        if [x['query_sha256'] for x in record['reused_obligations']] != [x['query_sha256'] for x in base['reused_obligations']]:
            raise ValueError('old shared obligation queries differ')
    return records

