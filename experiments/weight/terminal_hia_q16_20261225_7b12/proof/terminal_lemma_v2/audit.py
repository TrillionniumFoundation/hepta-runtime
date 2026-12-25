"""Read-only hash audit and non-Z3 evaluation of the two SAT witnesses."""
import hashlib
import json
from pathlib import Path
import time
from sexpr import parse


class Word:
    def __init__(self, value, width):
        self.width = width
        self.value = value % (1 << width)

    def __eq__(self, other):
        return isinstance(other, Word) and self.width == other.width and self.value == other.value


def evaluate(expr, env):
    if isinstance(expr, str):
        if expr == 'true': return True
        if expr == 'false': return False
        if expr.startswith('#x'): return Word(int(expr[2:], 16), 4 * (len(expr) - 2))
        if expr.startswith('#b'): return Word(int(expr[2:], 2), len(expr) - 2)
        return env[expr]
    op = expr[0]
    if op == 'let':
        bindings = {name: evaluate(value, env) for name, value in expr[1]}
        return evaluate(expr[2], {**env, **bindings})
    if op == 'ite':
        cond = evaluate(expr[1], env)
        if type(cond) is not bool: raise ValueError('ITE condition sort')
        return evaluate(expr[2] if cond else expr[3], env)
    if isinstance(op, list):
        if len(op) != 4 or op[:2] != ['_', 'extract']:
            raise ValueError('unsupported indexed operator')
        high, low = int(op[2]), int(op[3]); item = evaluate(expr[1], env)
        if not isinstance(item, Word) or not 0 <= low <= high < item.width:
            raise ValueError('extract bounds')
        return Word(item.value >> low, high - low + 1)
    args = [evaluate(arg, env) for arg in expr[1:]]
    if op in ['and', 'or', 'not']:
        if not all(type(arg) is bool for arg in args): raise ValueError('boolean sort')
        if op == 'and': return all(args)
        if op == 'or': return any(args)
        if len(args) != 1: raise ValueError('NOT arity')
        return not args[0]
    if op in ['=', 'distinct']:
        if len(args) != 2: raise ValueError('equality arity')
        equal = args[0] == args[1]
        return equal if op == '=' else not equal
    if not args or not all(isinstance(arg, Word) and arg.width == args[0].width for arg in args):
        raise ValueError('word sort')
    width, values = args[0].width, [arg.value for arg in args]
    if op == 'bvule': return values[0] <= values[1]
    if op == 'bvuge': return values[0] >= values[1]
    if op == 'bvnot': return Word(~values[0], width)
    if op == 'bvadd': return Word(sum(values), width)
    if op == 'bvmul':
        result = 1
        for value in values: result *= value
        return Word(result, width)
    if op in ['bvor', 'bvand']:
        result = values[0]
        for value in values[1:]: result = result | value if op == 'bvor' else result & value
        return Word(result, width)
    raise ValueError('unsupported word operator: ' + str(op))


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def main():
    cpu, wall = time.process_time(), time.monotonic()
    root = Path(__file__).resolve().parent
    freeze = json.loads((root / 'SOURCE_FREEZE.json').read_text())
    for name, expected in freeze['files'].items():
        if pin((root / name).read_bytes()) != expected: raise ValueError('frozen file changed: ' + name)
    result = json.loads((root / 'run/RESULT.json').read_text())
    if not (result['round_completed'] and result['expected_outcomes_all_match'] and result['positive_refinement_proved']):
        raise ValueError('incomplete proof round')
    if result['solver_checks_started'] != 9 or result['solver_checks_completed'] != 9:
        raise ValueError('actual new check count')
    if [row['result'] for row in result['lemmas']] != ['unsat'] * 6:
        raise ValueError('new lemma result mismatch')
    if [row['result'] for row in result['cases']] != ['unsat', 'sat', 'sat']:
        raise ValueError('final outcome mismatch')
    for row in result['lemmas'] + result['cases']:
        q = row['query']
        if pin((root / 'run' / q['name']).read_bytes()) != {k: q[k] for k in ['bytes', 'sha256']}:
            raise ValueError('saved query pin mismatch')
        receipt = json.loads((root / 'run' / (row['name'] + '.RESULT.json')).read_text())
        if any(row[key] != value for key, value in receipt.items()):
            raise ValueError('per-check receipt differs')
    witnesses = []
    for case in ['wrong_risk_multiplier', 'wrong_invalid_return']:
        witness = json.loads((root / 'run' / ('WITNESS_' + case + '.json')).read_text())
        env = {name: Word(value, 64) for name, value in witness['words_unsigned'].items()}
        env['initial_caller_bytes'] = ('constant_array', 64, 8, 0)
        forms = parse((root / 'subjects' / (case + '_queries') / '04-core_to_final_image_return_abort_and_caller_bytes.smt2').read_text())
        assertions = [form[1] for form in forms if form[0] == 'assert']
        truths = [evaluate(expr, env) for expr in assertions]
        if truths != [True] * 4: raise ValueError('non-Z3 original witness evaluation failed')
        expr = assertions[3]
        while expr[0] == 'let':
            env = {**env, **{name: evaluate(value, env) for name, value in expr[1]}}
            expr = expr[2]
        values = [env['a!16'].value, env['a!40'].value]
        if values != [witness['original_core_return'], witness['original_machine_return']] or values[0] == values[1]:
            raise ValueError('independent original returns differ from stored witness')
        witnesses.append({'case': case, 'original_assertions_all_true': True, 'Core_return': values[0], 'machine_return': values[1]})
    out = {'schema': 'hepta-terminal-v2-readonly-evidence-audit', 'complete': True,
           'frozen_files_verified': len(freeze['files']), 'new_check_queries_verified': 9,
           'reused_UNSAT_lemmas': 7, 'new_UNSAT_lemmas': 6,
           'positive_complete_mismatch_UNSAT': True, 'negative_original_witnesses_non_Z3': witnesses,
           'new_solver_checks': 0, 'new_native_calls': 0, 'new_compiler_calls': 0,
           'scope': 'hash/result collection plus exact integer evaluation of two witnesses; universal proof remains the recorded SMT composition, not finite tests',
           'CPU_seconds': time.process_time() - cpu, 'wall_seconds': time.monotonic() - wall}
    with (root / 'COLLECTION_AUDIT.json').open('x') as f: json.dump(out, f, indent=2, sort_keys=True); f.write('\n')
    print(json.dumps(out, sort_keys=True))


if __name__ == '__main__':
    main()
