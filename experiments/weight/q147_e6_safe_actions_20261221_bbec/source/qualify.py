"""Synthetic exact-arithmetic qualification; opens no actual world or value inputs."""
from pathlib import Path
from fractions import Fraction as F
from collections import Counter
import ast, copy, json, struct, sys, time
from common import Budget, LAWS, canonical, decode, exact_text, need, pin, save, stored_word
from core import prepare_law, fixed_terminals, one_step, safe_sets, diagnose_rows

ROOT = Path(__file__).resolve().parents[1]

def raises(call, message):
    try:
        call()
    except ValueError:
        return
    raise AssertionError(message)

def fixture():
    states = [{'tick': 0}, {'tick': 1}, {'tick': 1}]
    masks = [[True, True, True, False, True, True],
             [True, False, False, False, True, True],
             [True, False, False, False, True, True]]
    raw = {'posterior': [0.5]*3,
           'terminal_rewards': [[0., 0., 0., 0., 0., 9.],
                                [0., 0., 0., 0., 2., -2.], [0., 0., 0., 0., 4., -4.]],
           'edges': [[[[1., 1, 0.]], [[1., 2, 3.]], []], [[], [], []], [[], [], []]],
           'probability_sum_error_max': 0.}
    other = copy.deepcopy(raw)
    other['edges'][0][0][0][2] = 1.
    other['edges'][0][1][0][2] = 2.
    forward = [[0.]*50 for _ in states]
    for row in forward[1:]:
        row[4], row[5] = 1., -1.
    return states, masks, {'independent': raw, 'learned': other}, forward

def main():
    sys.set_int_max_str_digits(50000)
    wall, cpu, tests = time.monotonic(), time.process_time(), []
    def test(name, call):
        call()
        tests.append({'name': name, 'passed': True})
    def exact_normalization():
        states, masks, raw, _ = fixture()
        raw['independent']['edges'][0][0] = [[0.1, 1, 1.], [0.2, 2, 1.]]
        counts = Counter()
        law = prepare_law(raw['independent'], states, masks, counts, Budget())
        assert tuple(p for p, _, _ in law['edges'][0][1]) == (F(1, 3), F(2, 3))
        assert one_step(law, 0, 1, (F(0), F(2), F(4)), counts) == F(7, 3)
    test('normalize_exact_stored_F64_mass_before_one_step', exact_normalization)
    def fee_once():
        states, masks, raw, _ = fixture()
        raw['independent']['edges'][0][0] = [[2., 1, 2.]]
        law = prepare_law(raw['independent'], states, masks, Counter(), Budget())
        assert one_step(law, 0, 1, (F(0), F(7), F(4)), Counter()) == 5
        assert one_step(law, 0, 5, (F(0), F(7), F(4)), Counter()) == 9
    test('branch_fee_subtracted_once_and_terminal_has_no_continuation', fee_once)
    def signs():
        delta = {'independent': {0: F(0), 1: F(1), 2: F(1, 4), 3: F(-1, 2**57)},
                 'learned': {0: F(0), 1: F(1), 2: F(0), 3: F(0)}}
        out = safe_sets(delta, 0)
        assert out['safe_actions'] == [0, 1, 2]
        assert out['weak_strict_alternatives'] == [1, 2]
        assert out['both_strict_alternatives'] == [1]
    test('intersection_weak_strict_both_strict_and_tiny_negative', signs)
    def baseline_equality():
        d = {'independent': {0: F(0)}, 'learned': {0: F(1, 2**57)}}
        raises(lambda: safe_sets(d, 0), 'nonzero baseline cannot pass')
    test('baseline_zero_is_exact_without_tolerance', baseline_equality)
    def fixed_terminal_and_conflict():
        states, masks, raw, forward = fixture()
        packed = b''.join(struct.pack('<50d', *r) for r in forward)
        terminals = fixed_terminals(packed, masks)
        assert terminals == [0, 4, 4]
        counts = Counter()
        laws = {l: prepare_law(raw[l], states, masks, counts, Budget()) for l in LAWS}
        values = {l: (F(0), F(2), F(4)) for l in LAWS}
        occupancy = {l: (F(1), F(0), F(0)) for l in LAWS}
        before = copy.deepcopy(values)
        rows, summary = diagnose_rows(states, masks, laws, [0, 4, 4], values, terminals,
                                      [0], occupancy, counts, Budget())
        assert values == before and rows[0]['restricted_legal_actions'] == [0, 1, 2]
        assert rows[0]['both_strict_alternatives'] == [1, 2]
        assert 5 not in rows[0]['safe_actions']  # Fixed score prevents selecting this reward9 terminal.
        assert rows[0]['delta_exact']['independent'] == {'0': '0', '1': '2', '2': '1'}
        assert rows[0]['delta_exact']['learned'] == {'0': '0', '1': '1', '2': '2'}
        assert summary['counts']['conflict_states_has_both_strict_alternative'] == 1
        assert summary['safe_action_cardinality_histogram'] == {'3': 1, '1': 2}
        assert counts['E6_exact_zero_checks'] == 6
    test('fixed_terminal_tie_and_optimal_conflict_can_have_safe_alternatives', fixed_terminal_and_conflict)
    def no_root_gain_from_unreached_state():
        states = [{'tick': 0}, {'tick': 1}, {'tick': 2}]
        masks = [[True, False, False, False, True, True],
                 [True, True, False, False, True, True],
                 [True, False, False, False, True, True]]
        raw = {'posterior': [.5]*3, 'terminal_rewards': [[0.]*6, [0.]*6, [0., 0., 0., 0., 1., -1.]],
               'edges': [[[], [], []], [[[1., 2, 0.]], [], []], [[], [], []]],
               'probability_sum_error_max': 0.}
        laws = {l: prepare_law(raw, states, masks, Counter(), Budget()) for l in LAWS}
        values = {l: (F(0), F(0), F(1)) for l in LAWS}
        occ = {l: (F(1), F(0), F(0)) for l in LAWS}
        _, stats = diagnose_rows(states, masks, laws, [0, 0, 4], values, [0, 0, 4], [], occ, Counter(), Budget())
        assert stats['counts']['states_has_both_strict_alternative'] == 1
        assert stats['counts']['roots_has_both_strict_alternative'] == 0
        assert stats['counts']['baseline_reached_independent_has_both_strict_alternative'] == 0
    test('positive_unreached_state_does_not_become_root_improvement', no_root_gain_from_unreached_state)
    def rejects_bad_graphs():
        states, masks, original, _ = fixture()
        for replacement in ([[1., 0, 0.]], [[1., 3, 0.]], [[0., 1, 0.]], [[-1., 1, 0.]], [[1., 1, -1.]]):
            raw = copy.deepcopy(original['independent'])
            raw['edges'][0][0] = replacement
            raises(lambda: prepare_law(raw, states, masks, Counter(), Budget()), 'bad edge accepted')
        raw = copy.deepcopy(original['independent'])
        raw['edges'][0][2] = [[1., 1, 0.]]
        raises(lambda: prepare_law(raw, states, masks, Counter(), Budget()), 'illegal action edge accepted')
    test('reject_self_cycle_unclosed_child_zero_mass_negative_mass_fee_illegal_edges', rejects_bad_graphs)
    def represented_words():
        assert stored_word(.1) == F.from_float(.1) and stored_word(.1) != F(1, 10)
        raises(lambda: stored_word(2**53+1), 'nonexact integer conversion')
        raises(lambda: stored_word(True), 'bool is not F64 input')
        raises(lambda: stored_word(float('inf')), 'finite input requirement')
        assert exact_text('-1/144115188075855872') == F(-1, 2**57)
        raises(lambda: exact_text('0.1'), 'saved exact values require fraction syntax')
        raises(lambda: decode(b'{"x":1,"x":2}'), 'duplicate JSON rejected')
    test('stored_F64_and_saved_exact_text_are_distinct_semantics', represented_words)
    def source_boundary():
        allowed = {'argparse', 'ast', 'collections', 'copy', 'fractions', 'gzip', 'hashlib',
                   'io', 'json', 'math', 'pathlib', 're', 'resource', 'signal', 'struct',
                   'sys', 'time', 'traceback', 'common', 'core'}
        for path in sorted((ROOT/'source').glob('*.py')):
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    assert all(alias.name.split('.')[0] in allowed for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    assert node.module.split('.')[0] in allowed
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    assert node.func.id not in {'eval', 'exec', '__import__', 'compile'}
    test('source_imports_only_stdlib_and_local_diagnostic_core', source_boundary)
    sources = [{'relative_path': 'source/'+p.name, **pin(p.read_bytes())}
               for p in sorted((ROOT/'source').glob('*.py'))]
    result = {'schema': 'hepta.e6-safe-actions.synthetic.v1', 'status': 'PASS',
              'tests': tests, 'passed_tests': len(tests), 'source_files': sources,
              'actual_world_files_opened': 0, 'actual_world_advantage_rows': 0,
              'Actor_calls': 0, 'DP_recomputations': 0, 'fit_calls': 0, 'candidate_count': 0,
              'CPU_seconds': time.process_time()-cpu, 'wall_seconds': time.monotonic()-wall,
              'synthetic_success_is_not_actual177_quality_or_owner_acceptance': True}
    record = save(ROOT/'SYNTHETIC_QUALIFICATION.json', result)
    print(json.dumps({'status': 'PASS', 'passed_tests': len(tests), 'output': record,
                      'actual_world_advantage_rows': 0}))

if __name__ == '__main__':
    main()
