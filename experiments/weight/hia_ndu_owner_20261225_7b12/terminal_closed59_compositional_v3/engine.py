"""Durable bounded checks; never change original SMT, compiler, or ELF bytes."""
import json
import os
from pathlib import Path
import time
import z3
from ast_tools import CASES, fingerprint, nonlinear_count, sha

DEPS = Path('/tmp/wsp-terminal-closed59-solver-20261225-7b12/deps')


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()


def pin(raw):
    return {'bytes': len(raw), 'sha256': sha(raw)}


def checked_inputs(root):
    protocol = json.loads((root / 'PROTOCOL.json').read_bytes())
    freeze = json.loads((root / 'SOURCE_FREEZE.json').read_bytes())
    for name, identity in freeze['files'].items():
        if pin((root / name).read_bytes()) != identity:
            raise ValueError('frozen source/subject bytes differ: ' + name)
    for name, identity in freeze['solver_files'].items():
        if pin((DEPS / name).read_bytes()) != identity:
            raise ValueError('fixed solver bytes differ: ' + name)
    if z3.get_version_string() != '4.15.4' or protocol['solver_version'] != '4.15.4':
        raise ValueError('fixed solver version differs')
    if tuple(os.sched_getaffinity(0)) != (min(os.sched_getaffinity(0)),):
        raise ValueError('one CPU required')
    return protocol, freeze


class DurableRound:
    def __init__(self, target, protocol_pin):
        target.mkdir(mode=0o700)
        self.target, self.sequence, self.total_written = target, 0, 0
        self.start_cpu, self.start_wall = time.process_time(), time.monotonic()
        self.data = {'schema': 'hepta-closed59-compositional-round-v1',
                     'protocol': protocol_pin, 'round_completed': False,
                     'positive_refinement_proved': False, 'expected_outcomes_all_match': False,
                     'solver_checks_started': 0, 'solver_checks_completed': 0,
                     'lemma_checks_started': 0, 'final_checks_started': 0, 'witness_checks_started': 0,
                     'active': None, 'active_solver_check_bound': [0, 0],
                     'lemmas': [], 'transformations': [], 'cases': [],
                     'original_queries_and_UNKNOWN_results_unchanged': True,
                     'new_native_compiler_model_DP_gradient_world_calls': [0] * 6,
                     'live_admission_performed': False, 'automatic_retries': 0}
        self.put('START.json', self.data)
        self.snapshot()

    def sync(self):
        fd = os.open(self.target, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def put(self, name, value):
        raw = value if isinstance(value, bytes) else encoded(value)
        if len(raw) > 4 * 1024**2 or self.total_written + len(raw) > 24 * 1024**2:
            raise ValueError('frozen evidence file/total-write limit')
        with (self.target / name).open('xb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        self.sync()
        self.total_written += len(raw)
        return {'name': name, **pin(raw)}

    def snapshot(self):
        self.data.update(round_window_CPU_seconds=time.process_time() - self.start_cpu,
                         round_window_wall_seconds=time.monotonic() - self.start_wall,
                         cumulative_evidence_bytes_written_before_snapshot=self.total_written)
        name = '.SUMMARY.%04d.json' % self.sequence
        self.sequence += 1
        self.put(name, self.data)
        os.replace(self.target / name, self.target / 'SUMMARY.json')
        self.sync()

    def check(self, name, goal, assumptions, kind):
        limits = {'lemma': (20, 2000), 'final': (1, 15000), 'witness': (2, 2000)}
        if kind not in limits or self.data['solver_checks_started'] >= 23:
            raise ValueError('frozen solver dispatch inventory')
        limit, timeout = limits[kind]
        field = kind + '_checks_started'
        if self.data[field] >= limit:
            raise ValueError('frozen per-kind check bound')
        if time.process_time() - self.start_cpu > 82 or time.monotonic() - self.start_wall > 112:
            raise TimeoutError('cleanup reserve before next solver check')
        if kind == 'lemma' and assumptions:
            raise ValueError('word lemmas must be unconditional')
        solver = z3.Then('simplify', 'solve-eqs', 'smt').solver() if kind == 'lemma' else z3.Solver()
        solver.set(timeout=timeout, random_seed=0)
        solver.add(*assumptions, goal)
        query = self.put(name + '.smt2', solver.to_smt2().encode())
        record = {'name': name, 'kind': kind, 'query': query, 'goal_sha256': fingerprint(goal),
                  'assumption_sha256': [fingerprint(a) for a in assumptions],
                  'timeout_ms': timeout, 'result': 'not_returned',
                  'strategy': 'simplify,solve-eqs,smt' if kind == 'lemma' else 'solver',
                  'nonlinear_variable_products_before_solver_simplification': nonlinear_count(goal)}
        self.put(name + '.INTENT.json', record)
        self.data.update(active=name, active_solver_check_bound=[0, 1])
        self.data['solver_checks_started'] += 1
        self.data[field] += 1
        self.snapshot()
        cpu, wall = time.process_time(), time.monotonic()
        answer = solver.check()
        record.update(result=str(answer), CPU_seconds=time.process_time() - cpu,
                      wall_seconds=time.monotonic() - wall,
                      reason_unknown=solver.reason_unknown() if answer == z3.unknown else None)
        self.put(name + '.RESULT.json', record)
        self.data['solver_checks_completed'] += 1
        self.data.update(active=None, active_solver_check_bound=[0, 0])
        self.snapshot()
        return record, solver


def reuse_obligations(root, solver_identity):
    records = {}
    for case in CASES:
        raw = (root / (case + '.result.json')).read_bytes()
        report = json.loads(raw)['validation']
        for field, name in [('core_sha256', case + '.core.json'),
                            ('object_sha256', 'program.o'), ('final_image_sha256', 'program.so')]:
            if report['subject'][field] != sha((root / name).read_bytes()):
                raise ValueError('original report/artifact identity differs')
        if report['solver'] != solver_identity:
            raise ValueError('original solver identity differs')
        old = report['obligations'][:4]
        if len(report['obligations']) != 5 or [v['result'] for v in old] != ['sat', 'unsat', 'unsat', 'unsat']:
            raise ValueError('original auxiliary obligations are incomplete')
        for record in report['obligations']:
            if record['query_sha256'] != sha((root / (case + '_queries') / record['query_file']).read_bytes()):
                raise ValueError('original query identity differs')
        records[case] = {'source_report': pin(raw), 'subject': report['subject'],
                         'image_binding': report['image_binding'], 'source_identity': report['source_identity'],
                         'assumptions': report['assumptions'], 'solver': report['solver'],
                         'reused_obligations': old, 'original_final_obligation': report['obligations'][4],
                         'new_solver_checks_for_reused_obligations': 0}
    first = records['positive']
    for r in records.values():
        if r['image_binding'] != first['image_binding'] or r['source_identity'] != first['source_identity']:
            raise ValueError('original common implementation/image differs')
        if [v['query_sha256'] for v in r['reused_obligations']] != [v['query_sha256'] for v in first['reused_obligations']]:
            raise ValueError('original auxiliary query identity differs across cases')
    return records
