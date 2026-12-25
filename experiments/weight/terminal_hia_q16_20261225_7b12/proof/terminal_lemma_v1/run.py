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
            'schema': 'hepta-terminal-compositional-proof-round-v1',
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

    def check(self, name, goal, assumptions, timeout_ms):
        if time.process_time() - self.cpu_start > 82 or time.monotonic() - self.wall_start > 112:
            raise TimeoutError('round reserve reached before dispatch')
        solver = z3.Solver()
        solver.set(timeout=timeout_ms, random_seed=0)
        solver.add(*assumptions, goal)
        query_pin = self.put(name + '.smt2', solver.to_smt2().encode())
        record = {
            'name': name, 'query': query_pin, 'goal_sha256': fingerprint(goal),
            'assumption_sha256': [fingerprint(x) for x in assumptions],
            'timeout_ms': timeout_ms, 'result': 'not_returned',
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


def execute(root, out):
    protocol, freeze = checked_inputs(root)
    rnd = DurableRound(out, sha((root / 'PROTOCOL.json').read_bytes()))
    try:
        ds = declarations()
        subjects = {case: Subject(root / 'subjects', case, ds) for case in CASES}
        pairs = subjects[CASES[0]].concrete_pairs()
        for case in CASES:
            other = subjects[case].concrete_pairs()
            if [(n, fingerprint(l), fingerprint(r)) for n, l, r in other] != [(n, fingerprint(l), fingerprint(r)) for n, l, r in pairs]:
                raise ValueError('common lemma differs across cases')
            if [fingerprint(x) for x in subjects[case].assumptions] != [fingerprint(x) for x in subjects[CASES[0]].assumptions]:
                raise ValueError('ABI assumptions differ')
        rnd.put('REUSED_OBLIGATIONS.json', reuse_obligations(root / 'subjects'))
        approved_pairs = []
        for i, (name, left, right) in enumerate(pairs):
            goal = z3.Not(left == right)
            if nonlinear_count(goal):
                raise ValueError('concrete lemma has variable multiplication')
            rec, _ = rnd.check(f'lemma_{i:02d}_{name}', goal, [], protocol['lemma_timeout_ms'])
            rnd.data['lemmas'].append(rec)
            rnd.snapshot()
            if rec['result'] != 'unsat':
                raise RuntimeError('unproved concrete lemma; no rewrite authorized')
            approved_pairs.append((left, right))
        sx, sy = z3.BitVecs('strict_schema_x strict_schema_y', 64)
        strict_left, strict_right = z3.And(z3.ULE(sx, sy), z3.Not(sx == sy)), z3.ULT(sx, sy)
        strict_goal = z3.Not(strict_left == strict_right)
        strict_rec, _ = rnd.check('lemma_06_strict_unsigned', strict_goal, [], protocol['lemma_timeout_ms'])
        rnd.data['lemmas'].append(strict_rec)
        rnd.snapshot()
        if strict_rec['result'] != 'unsat':
            raise RuntimeError('unproved strict lemma; no strict rewrite authorized')
        ring_cache, ring_count = {}, 0
        for case in CASES:
            subject = subjects[case]
            goal = subject.goal
            common_step = {'case': case, 'kind': 'six_proved_word_equalities', 'before_sha256': fingerprint(goal), 'rules': []}
            for (name, left, right), proof in zip(pairs, rnd.data['lemmas'][:6]):
                count = occurrence_count(subject.goal, left)
                if count < 1:
                    raise ValueError('concrete rewrite pattern absent')
                common_step['rules'].append({'name': name, 'left_sha256': fingerprint(left), 'right_sha256': fingerprint(right), 'unique_AST_occurrences': count, 'proof_query_sha256': proof['query']['sha256']})
            goal = exact_substitute(goal, approved_pairs)
            common_step['after_sha256'] = fingerprint(goal)
            rnd.data['transformations'].append(common_step)
            for alias in ('a!36', 'a!39'):
                condition = exact_substitute(subject.term(alias, boolean=True), approved_pairs)
                proposal = strict_proposal(condition)
                if occurrence_count(goal, condition) < 1:
                    raise ValueError('strict rewrite pattern absent')
                key = fingerprint(proposal['proof_goal'])
                if key not in ring_cache:
                    if ring_count >= protocol['maximum_ring_lemmas']:
                        raise ValueError('ring lemma count bound')
                    rec, _ = rnd.check(f'ring_{ring_count:02d}_{case}_{alias.replace("!", "_")}', proposal['proof_goal'], [], protocol['lemma_timeout_ms'])
                    ring_count += 1
                    rnd.data['lemmas'].append(rec)
                    rnd.snapshot()
                    if rec['result'] != 'unsat':
                        raise RuntimeError('unproved modular equality; no rewrite authorized')
                    ring_cache[key] = rec
                inst_left = exact_substitute(strict_left, [(sx, proposal['x']), (sy, proposal['y'])])
                inst_right = exact_substitute(strict_right, [(sx, proposal['x']), (sy, proposal['y'])])
                if not inst_left.eq(proposal['intermediate']) or not inst_right.eq(proposal['replacement']):
                    raise ValueError('proved generic schema instantiation changed')
                intermediate_goal = exact_substitute(goal, [(proposal['old_equality'], proposal['new_equality'])])
                if occurrence_count(intermediate_goal, proposal['intermediate']) < 1:
                    raise ValueError('equality congruence did not produce exact strict instance')
                after = exact_substitute(intermediate_goal, [(proposal['intermediate'], proposal['replacement'])])
                rnd.data['transformations'].append({
                    'case': case, 'kind': 'proved_modular_equality_then_strict_schema', 'alias': alias,
                    'before_sha256': fingerprint(goal), 'intermediate_sha256': fingerprint(intermediate_goal), 'after_sha256': fingerprint(after),
                    'equality_left_sha256': fingerprint(proposal['old_equality']), 'equality_right_sha256': fingerprint(proposal['new_equality']),
                    'ring_proof_query_sha256': ring_cache[key]['query']['sha256'], 'strict_proof_query_sha256': strict_rec['query']['sha256'],
                    'opaque_atoms': proposal['atoms'], 'exact_instantiation_checked': True,
                })
                goal = after
            rnd.snapshot()
            rec, solver = rnd.check('final_' + case, goal, subject.assumptions, protocol['final_timeout_ms'])
            rec.update(case=case, original_query_sha256=sha(subject.raw), original_goal_sha256=fingerprint(subject.goal), transformed_goal_sha256=fingerprint(goal))
            rec['expected'] = 'unsat' if case == 'positive' else 'sat'
            if rec['result'] == 'sat':
                model = solver.model()
                original_truth = [z3.is_true(model.eval(x, model_completion=True)) for x in subject.assertions]
                if original_truth != [True] * 4:
                    raise ValueError('SAT witness fails original saved query')
                values = {name: model.eval(ds[name], model_completion=True).as_long() for name in ['abi_word_0', 'abi_word_1', 'abi_word_2', 'initial_rsp']}
                core_return = model.eval(subject.term('a!16'), model_completion=True).as_long()
                machine_return = model.eval(subject.term('a!40'), model_completion=True).as_long()
                if core_return == machine_return:
                    raise ValueError('SAT return mismatch absent')
                witness = {'case': case, 'words_unsigned': values, 'words_hex': {k: f'{v:016x}' for k, v in values.items()}, 'original_four_assertions_true': original_truth, 'core_return': core_return, 'machine_return': machine_return, 'model_smt2': model.sexpr()}
                rec['original_query_witness'] = rnd.put('WITNESS_' + case + '.json', witness)
            rnd.data['cases'].append(rec)
            rnd.snapshot()
        rnd.data['round_completed'] = True
        rnd.data['expected_outcomes_all_match'] = all(x['result'] == x['expected'] for x in rnd.data['cases'])
        rnd.data['positive_refinement_proved'] = rnd.data['cases'][0]['result'] == 'unsat'
        rnd.data['new_proof_scope'] = 'Saved original Core/x86/ELF symbolic model query, original ABI assumptions, proved AST congruence; prior four obligations reused by exact query and subject hashes.'
        rnd.data['not_claimed'] = ['kernel-checked theorem', 'complete hardware ISA refinement', 'live Safe Core admission', 'new native execution', 'replacement of historical UNKNOWN outcomes']
    except BaseException as error:
        rnd.data['round_completed'] = False
        rnd.data['failure'] = {'type': type(error).__name__, 'message': str(error)[:1024]}
    finally:
        signal.signal(signal.SIGXCPU, signal.SIG_IGN)
        signal.alarm(0)
        rnd.snapshot()
        try:
            rnd.put('RESULT.json', rnd.data)
        except BaseException as error:
            rnd.data['round_completed'] = False
            rnd.data['result_write_failure'] = type(error).__name__
            rnd.snapshot()
    return rnd.data


def timeout_handler(signum, frame):
    raise TimeoutError('bounded proof round signal ' + str(signum))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CPU, (85, 90))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3, 2 * 1024 ** 3))
    signal.signal(signal.SIGXCPU, timeout_handler)
    signal.signal(signal.SIGALRM, timeout_handler)
    signal.alarm(115)
    result = execute(Path(__file__).resolve().parent, Path(args.output).resolve())
    print(json.dumps({k: result[k] for k in ['round_completed', 'expected_outcomes_all_match', 'positive_refinement_proved', 'solver_checks_started', 'solver_checks_completed', 'CPU_seconds', 'wall_seconds']}, sort_keys=True))
