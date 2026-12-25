"""One explicit successor round: word abstraction and proved congruence."""
import argparse
import json
from pathlib import Path
import resource
import signal
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, '/tmp/hia-audit-cd368ef5a249/deps')
import z3
from congruence import CASES, Subject, abstract_root_first, declarations, exact_substitute, fingerprint, nonlinear_count, nodes, occurrence_count, sha
from engine import DurableRound, checked_inputs, reuse_obligations


def generic_rules():
    x, y, t = z3.BitVecs('word_x word_y scalar_word_t', 64)
    condition = z3.Bool('word_condition')
    return {
        'equality_symmetry': (x == y, y == x, (x, y)),
        'negative_constant_product': (z3.BitVecVal(-327680, 64) * t,
            z3.BitVecVal(-1, 64) * (z3.BitVecVal(327680, 64) * t), (t,)),
        'unsigned_order_complement': (z3.ULT(x, y), z3.Not(z3.ULE(y, x)), (x, y)),
        'ITE_complement': (z3.If(z3.Not(condition), x, y), z3.If(condition, y, x), (condition, x, y)),
    }


def load_proved_v1(root, pairs):
    directory = root / 'reused_v1'
    previous = json.loads((directory / 'ROUND_RESULT.json').read_text())
    if previous['solver_checks_completed'] != 8 or previous['cases'] != []:
        raise ValueError('v1 completion scope changed')
    if [r['result'] for r in previous['lemmas']] != ['unsat'] * 7 + ['unknown']:
        raise ValueError('v1 results changed')
    current = json.loads((root / 'PROTOCOL.json').read_text())['solver_identity']
    if json.loads((directory / 'PROTOCOL.json').read_text())['solver_identity'] != current:
        raise ValueError('reused proof solver identity differs')
    sx, sy = z3.BitVecs('strict_schema_x strict_schema_y', 64)
    sl, sr = z3.And(z3.ULE(sx, sy), z3.Not(sx == sy)), z3.ULT(sx, sy)
    goals = [z3.Not(left == right) for _, left, right in pairs] + [z3.Not(sl == sr)]
    records = []
    for old, goal in zip(previous['lemmas'][:7], goals):
        if old['result'] != 'unsat' or old['assumption_sha256'] != [] or old['goal_sha256'] != fingerprint(goal):
            raise ValueError('reused lemma is not identical unconditional UNSAT')
        query = old['query']; raw = (directory / query['name']).read_bytes()
        if len(raw) != query['bytes'] or sha(raw) != query['sha256']:
            raise ValueError('reused lemma query bytes differ')
        if json.loads((directory / (old['name'] + '.RESULT.json')).read_text()) != old:
            raise ValueError('reused per-check result differs')
        records.append({**old, 'reused_from': 'terminal_lemma_v1', 'new_solver_check': False})
    return records, (sx, sy, sl, sr)


def instantiate(rule, arguments):
    left, right, variables = rule
    if len(variables) != len(arguments):
        raise ValueError('lemma instantiation arity')
    pairs = list(zip(variables, arguments))
    return exact_substitute(left, pairs), exact_substitute(right, pairs)


def strict_parts(condition):
    if condition.decl().kind() != z3.Z3_OP_AND or condition.num_args() != 2:
        raise ValueError('fixed strict condition shape')
    compare, noteq = condition.children()
    if compare.decl().kind() != z3.Z3_OP_ULEQ or noteq.decl().kind() != z3.Z3_OP_NOT:
        raise ValueError('fixed strict condition operators')
    x, y = compare.children()
    return noteq.arg(0), x == y, x, y


def stop_abstraction(condition, atoms):
    old, new, x, y = strict_parts(condition)
    variables = [z3.BitVec('stop_word_' + str(i), 64) for i in range(len(atoms))]
    mapping = {a.get_id(): v for a, v in zip(atoms, variables)}
    ao, an = abstract_root_first(old, mapping), abstract_root_first(new, mapping)
    restore = list(zip(variables, atoms))
    if not exact_substitute(ao, restore).eq(old) or not exact_substitute(an, restore).eq(new):
        raise ValueError('stop abstraction does not instantiate exactly')
    forward, backward = z3.And(ao, z3.Not(an)), z3.And(an, z3.Not(ao))
    if nonlinear_count(forward) or nonlinear_count(backward):
        raise ValueError('nonlinear stop lemma')
    allowed = {v.get_id() for v in variables}
    for item in nodes(z3.And(forward, backward)):
        if item.decl().kind() == z3.Z3_OP_UNINTERPRETED and item.get_id() not in allowed:
            raise ValueError('nonabstracted input in stop lemma')
    return old, new, forward, backward, [(fingerprint(a), str(v)) for a, v in zip(atoms, variables)]


def execute(root, out):
    protocol, freeze = checked_inputs(root)
    rnd = DurableRound(out, sha((root / 'PROTOCOL.json').read_bytes()))
    try:
        ds = declarations()
        subjects = {case: Subject(root / 'subjects', case, ds) for case in CASES}
        pairs = subjects['positive'].concrete_pairs()
        for subject in subjects.values():
            if [(n, fingerprint(l), fingerprint(r)) for n, l, r in subject.concrete_pairs()] != [(n, fingerprint(l), fingerprint(r)) for n, l, r in pairs]:
                raise ValueError('common lemma differs across cases')
            if [fingerprint(x) for x in subject.assumptions] != [fingerprint(x) for x in subjects['positive'].assumptions]:
                raise ValueError('original ABI assumption identity differs')
        proved_v1, strict_schema = load_proved_v1(root, pairs)
        rnd.data['reused_lemmas'] = proved_v1
        rnd.put('REUSED_OBLIGATIONS.json', reuse_obligations(root / 'subjects'))
        rnd.snapshot()
        rules, proofs = generic_rules(), {}
        for name, rule in rules.items():
            goal = z3.Not(rule[0] == rule[1])
            if nonlinear_count(goal):
                raise ValueError('generic word lemma is nonlinear')
            rec, _ = rnd.check('lemma_' + name, goal, [], protocol['lemma_timeout_ms'], strategy='lemma')
            rnd.data['lemmas'].append(rec); rnd.snapshot()
            if rec['result'] != 'unsat':
                raise RuntimeError('unproved generic word lemma; no application')
            proofs[name] = rec
        common_pairs = [(left, right) for _, left, right in pairs]
        sx, sy, strict_left, strict_right = strict_schema
        stop_cache = {}
        for case, subject in subjects.items():
            goal = subject.goal
            step = {'case': case, 'kind': 'six_v1_proved_word_equalities', 'before': fingerprint(goal), 'rules': []}
            for (name, left, right), proof in zip(pairs, proved_v1[:6]):
                count = occurrence_count(goal, left)
                if count < 1:
                    raise ValueError('common exact AST missing')
                step['rules'].append({'name': name, 'left': fingerprint(left), 'right': fingerprint(right), 'AST_occurrences': count, 'proof_query': proof['query']['sha256']})
            goal = exact_substitute(goal, common_pairs)
            step['after'] = fingerprint(goal); rnd.data['transformations'].append(step)
            native_u = exact_substitute(subject.term('a!23'), common_pairs)
            negative_u = exact_substitute(subject.term('a!37'), common_pairs)
            if native_u.decl().kind() != z3.Z3_OP_BMUL or native_u.num_args() != 2:
                raise ValueError('fixed positive product changed')
            neg_left, neg_right = instantiate(rules['negative_constant_product'], (native_u.arg(1),))
            if not neg_left.eq(negative_u) or occurrence_count(goal, neg_left) < 1:
                raise ValueError('negative product schema does not match')
            before = goal; goal = exact_substitute(goal, [(neg_left, neg_right)])
            rnd.data['transformations'].append({'case': case, 'kind': 'negative_constant_product', 'before': fingerprint(before), 'after': fingerprint(goal), 'left': fingerprint(neg_left), 'right': fingerprint(neg_right), 'proof_query': proofs['negative_constant_product']['query']['sha256']})
            comparisons = []
            for alias in ('a!36', 'a!39'):
                condition = exact_substitute(exact_substitute(subject.term(alias, boolean=True), common_pairs), [(neg_left, neg_right)])
                oldeq, neweq, x, y = strict_parts(condition)
                if occurrence_count(goal, condition) < 1:
                    raise ValueError('strict machine condition missing')
                if alias == 'a!36':
                    sym_left, sym_right = instantiate(rules['equality_symmetry'], (oldeq.arg(0), oldeq.arg(1)))
                    if not sym_left.eq(oldeq) or not sym_right.eq(neweq):
                        raise ValueError('whole-word equality symmetry instance mismatch')
                    evidence = {'proof_query': proofs['equality_symmetry']['query']['sha256'], 'whole_word_atoms': [fingerprint(oldeq.arg(0)), fingerprint(oldeq.arg(1))]}
                else:
                    native_v = exact_substitute(subject.term('a!26'), common_pairs)
                    native_l = exact_substitute(subject.term('a!34'), common_pairs)
                    native_mid = exact_substitute(subject.term('a!28'), common_pairs)
                    native_w = z3.BitVecVal(-655360, 64) * native_mid
                    ao, an, forward, backward, atom_record = stop_abstraction(condition, [native_u, native_v, native_w, native_l])
                    if not ao.eq(oldeq) or not an.eq(neweq):
                        raise ValueError('stop equality extraction differs')
                    cache_key = (fingerprint(forward), fingerprint(backward))
                    if cache_key not in stop_cache:
                        if stop_cache:
                            raise ValueError('fixed stop lemma changed across cases')
                        entries = []
                        for direction, lemma_goal in [('forward', forward), ('backward', backward)]:
                            rec, _ = rnd.check('lemma_stop_' + direction, lemma_goal, [], protocol['lemma_timeout_ms'], strategy='lemma')
                            rnd.data['lemmas'].append(rec); rnd.snapshot()
                            if rec['result'] != 'unsat':
                                raise RuntimeError('unproved stop implication; no equality rewrite')
                            entries.append(rec)
                        stop_cache[cache_key] = entries
                    evidence = {'proof_queries': [r['query']['sha256'] for r in stop_cache[cache_key]], 'whole_word_atoms': atom_record}
                intermediate = exact_substitute(condition, [(oldeq, neweq)])
                strict_instance = exact_substitute(strict_left, [(sx, x), (sy, y)])
                replacement = exact_substitute(strict_right, [(sx, x), (sy, y)])
                if not strict_instance.eq(intermediate):
                    raise ValueError('strict schema does not instantiate exactly')
                before = goal
                goal = exact_substitute(goal, [(oldeq, neweq)])
                if occurrence_count(goal, intermediate) < 1:
                    raise ValueError('equality congruence failed')
                goal = exact_substitute(goal, [(intermediate, replacement)])
                rnd.data['transformations'].append({'case': case, 'kind': 'proved_equality_then_reused_strict', 'alias': alias, 'before': fingerprint(before), 'after': fingerprint(goal), 'equality_left': fingerprint(oldeq), 'equality_right': fingerprint(neweq), 'equality_proofs': evidence, 'strict_proof_query': proved_v1[6]['query']['sha256']})
                comp_left, comp_right = instantiate(rules['unsigned_order_complement'], (x, y))
                if not comp_left.eq(replacement) or occurrence_count(goal, comp_left) < 1:
                    raise ValueError('order-complement instance missing')
                before = goal; goal = exact_substitute(goal, [(comp_left, comp_right)])
                comparisons.append(comp_right.arg(0))
                rnd.data['transformations'].append({'case': case, 'kind': 'unsigned_order_complement', 'before': fingerprint(before), 'after': fingerprint(goal), 'left': fingerprint(comp_left), 'right': fingerprint(comp_right), 'proof_query': proofs['unsigned_order_complement']['query']['sha256']})
            for condition in reversed(comparisons):
                matches = [n for n in nodes(goal) if n.decl().kind() == z3.Z3_OP_ITE and n.arg(0).eq(z3.Not(condition)) and z3.is_bv(n) and n.size() == 64]
                if len(matches) != 1:
                    raise ValueError('fixed machine ITE complement count')
                node = matches[0]
                left, right = instantiate(rules['ITE_complement'], (condition, node.arg(1), node.arg(2)))
                if not left.eq(node):
                    raise ValueError('ITE instance not exact')
                before = goal; goal = exact_substitute(goal, [(left, right)])
                rnd.data['transformations'].append({'case': case, 'kind': 'ITE_complement', 'before': fingerprint(before), 'after': fingerprint(goal), 'left': fingerprint(left), 'right': fingerprint(right), 'proof_query': proofs['ITE_complement']['query']['sha256']})
            rnd.snapshot()
            rec, solver = rnd.check('final_' + case, goal, subject.assumptions, protocol['final_timeout_ms'])
            rec.update(case=case, expected='unsat' if case == 'positive' else 'sat', original_query_sha256=sha(subject.raw), original_goal_sha256=fingerprint(subject.goal), transformed_goal_sha256=fingerprint(goal))
            if rec['result'] == 'sat':
                model = solver.model()
                truths = [z3.is_true(model.eval(x, model_completion=True)) for x in subject.assertions]
                if truths != [True] * 4:
                    raise ValueError('SAT model does not satisfy original complete query')
                values = {name: model.eval(ds[name], model_completion=True).as_long() for name in ['abi_word_0', 'abi_word_1', 'abi_word_2', 'initial_rsp']}
                cr = model.eval(subject.term('a!16'), model_completion=True).as_long()
                mr = model.eval(subject.term('a!40'), model_completion=True).as_long()
                if cr == mr:
                    raise ValueError('original return values agree under SAT witness')
                witness = {'case': case, 'words_unsigned': values, 'words_hex': {k: f'{v:016x}' for k, v in values.items()}, 'original_four_assertions_true': truths, 'original_core_return': cr, 'original_machine_return': mr, 'model_smt2': model.sexpr()}
                rec['original_query_witness'] = rnd.put('WITNESS_' + case + '.json', witness)
            rnd.data['cases'].append(rec); rnd.snapshot()
        rnd.data['round_completed'] = True
        rnd.data['expected_outcomes_all_match'] = all(r['result'] == r['expected'] for r in rnd.data['cases'])
        rnd.data['positive_refinement_proved'] = rnd.data['cases'][0]['result'] == 'unsat'
        rnd.data['new_proof_scope'] = 'Original saved complete mismatch and original ABI, via unconditional word-lemma instantiation and exact AST congruence; prior obligations reused by pins.'
        rnd.data['not_claimed'] = ['kernel-checked proof', 'complete hardware ISA refinement', 'live admission', 'native execution', 'replacement of v1 or historical UNKNOWN results']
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
