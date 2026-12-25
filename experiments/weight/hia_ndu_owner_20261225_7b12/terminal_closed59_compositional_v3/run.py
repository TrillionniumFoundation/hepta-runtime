"""One bounded closed59 proof round; no HIA, compiler, model or native dispatch."""
from pathlib import Path
import argparse
import ctypes
import hashlib
import json
import os
import resource
import signal
import sys

ROOT = Path(__file__).resolve().parent
DEPS = Path('/tmp/wsp-terminal-closed59-solver-20261225-7b12/deps')


def interrupted(signum, frame):
    raise TimeoutError('bounded closed59 proof signal')


def precheck():
    freeze = json.loads((ROOT / 'SOURCE_FREEZE.json').read_bytes())
    for base, field in [(ROOT, 'files'), (DEPS, 'solver_files')]:
        for name, expected in freeze[field].items():
            raw = (base / name).read_bytes()
            if {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()} != expected:
                raise ValueError('frozen source or solver bytes differ')
    if any(DEPS.rglob('*.pyc')):
        raise ValueError('unbound solver bytecode present')


def execute(out):
    import z3
    from loaded_solver_identity import _solver_identity
    from ast_tools import CASES, Subject, declarations, fingerprint, sha
    from engine import DurableRound, checked_inputs, pin, reuse_obligations
    from plan import LEMMA_ORDER, execute_plan
    rnd = DurableRound(out, pin((ROOT / 'PROTOCOL.json').read_bytes()))
    try:
        protocol, freeze = checked_inputs(ROOT)
        if Path(z3.__file__).resolve() != DEPS / 'z3/__init__.py':
            raise ValueError('unbound Z3 Python package loaded')
        observed_solver_identity = _solver_identity(z3)
        if observed_solver_identity != protocol['solver_identity']:
            raise ValueError('loaded solver binding or dynamic library identity differs')
        ds = declarations()
        subjects = {case: Subject(ROOT / 'subjects', case, ds) for case in CASES}
        for subject in subjects.values():
            if [fingerprint(a) for a in subject.assumptions] != [fingerprint(a) for a in subjects['positive'].assumptions]:
                raise ValueError('original shared ABI assertions differ')
        rnd.put('REUSED_OBLIGATIONS.json', reuse_obligations(ROOT / 'subjects', protocol['solver_identity']))
        rnd.data['subject_queries'] = {case: pin(s.raw) for case, s in subjects.items()}
        rnd.data['loaded_solver_identity'] = observed_solver_identity
        rnd.snapshot()
        original = subjects['positive']
        goal = execute_plan(original, rnd)
        if len(rnd.data['lemmas']) != 18 or len(LEMMA_ORDER) != 18:
            raise ValueError('complete fixed eighteen-lemma menu required')
        rec, _ = rnd.check('final_positive', goal, original.assumptions, 'final')
        case = {**rec, 'case': 'positive', 'expected': 'unsat',
                'original_query_sha256': sha(original.raw), 'original_goal_sha256': fingerprint(original.goal),
                'transformed_goal_sha256': fingerprint(goal), 'ABI_assertions_unchanged': True}
        rnd.put('CASE_positive.json', case)
        rnd.data['cases'].append(case)
        rnd.snapshot()
        if rec['result'] != 'unsat':
            raise RuntimeError('complete original positive mismatch not proved UNSAT')
        witnesses = [('invalid_return', (65537, 0, 0)), ('omitted_last_cell_clip', (32768, 65537, 131072))]
        for name, values in witnesses:
            subject = subjects[name]
            fixed = [ds['abi_word_' + str(i)] == z3.BitVecVal(value, 64) for i, value in enumerate(values)]
            rec, solver = rnd.check('witness_' + name, subject.goal, subject.assumptions + fixed, 'witness')
            case = {**rec, 'case': name, 'expected': 'sat', 'original_query_sha256': sha(subject.raw),
                    'original_goal_sha256': fingerprint(subject.goal), 'fixed_existing_words': list(values),
                    'scope': 'Original complete-query witness check only; not a new all-input counterexample search.'}
            if rec['result'] != 'sat':
                rnd.data['cases'].append(case)
                rnd.snapshot()
                raise RuntimeError('fixed original negative witness not validated')
            model = solver.model()
            truths = [z3.is_true(model.eval(a, model_completion=True)) for a in subject.assertions]
            if truths != [True] * 4:
                raise ValueError('negative model does not satisfy all four original assertions')
            actual = [model.eval(ds['abi_word_' + str(i)], model_completion=True).as_long() for i in range(3)]
            core, machine = [model.eval(v, model_completion=True).as_long() for v in subject.returns()]
            if actual != list(values) or core == machine:
                raise ValueError('original returned words do not certify the fixed negative witness')
            witness = {'case': name, 'original_four_assertions_true': truths,
                       'fixed_words_unsigned': actual, 'initial_rsp': model.eval(ds['initial_rsp'], model_completion=True).as_long(),
                       'original_core_return': core, 'original_machine_return': machine,
                       'model_smt2': model.sexpr()}
            case['original_query_witness'] = rnd.put('WITNESS_' + name + '.json', witness)
            rnd.put('CASE_' + name + '.json', case)
            rnd.data['cases'].append(case)
            rnd.snapshot()
        if rnd.data['solver_checks_started'] != 21 or rnd.data['solver_checks_completed'] != 21:
            raise ValueError('fixed complete inventory is eighteen lemmas plus three case checks')
        rnd.data.update(round_completed=True, positive_refinement_proved=True,
                        expected_outcomes_all_match=True,
                        proof_scope='Original supplied ELF/Core mismatch under the unchanged original ABI, via individually proved unconditional equalities and checked AST congruence; original auxiliary obligations reused by byte identities.',
                        excluded_claims=['kernel-checked proof','complete hardware ISA','live admission','native execution','replacement of original UNKNOWN receipts'])
    except BaseException as error:
        rnd.data.update(round_completed=False, failure={'type': type(error).__name__, 'message': str(error)[:1024]})
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGXCPU, signal.SIG_IGN)
        rnd.snapshot()
        try:
            rnd.put('RESULT.json', rnd.data)
        except BaseException as error:
            rnd.data.update(round_completed=False, result_persistence_failure=type(error).__name__)
            rnd.snapshot()
    return rnd.data


def main():
    if not __debug__:
        raise RuntimeError('optimized Python is outside the frozen proof contract')
    parser = argparse.ArgumentParser()
    parser.add_argument('--parent-pid', required=True, type=int)
    args = parser.parse_args()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != args.parent_pid:
        raise RuntimeError('parent-death binding failed')
    resource.setrlimit(resource.RLIMIT_CPU, (85, 90))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024**2,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGXCPU, interrupted)
    signal.signal(signal.SIGALRM, interrupted)
    signal.alarm(115)
    sys.dont_write_bytecode = True
    precheck()
    sys.path.insert(0, str(DEPS))
    result = execute(ROOT / 'run')
    print(json.dumps({key: result[key] for key in ['round_completed', 'positive_refinement_proved',
        'expected_outcomes_all_match', 'solver_checks_started', 'solver_checks_completed',
        'round_window_CPU_seconds', 'round_window_wall_seconds']}, sort_keys=True))
    return 0 if result['round_completed'] and result['expected_outcomes_all_match'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
