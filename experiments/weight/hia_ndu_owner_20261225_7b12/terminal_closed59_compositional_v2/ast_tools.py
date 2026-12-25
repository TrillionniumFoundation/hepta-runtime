"""Exact frozen-query extraction and substitution, without solver dispatch."""
import hashlib
import z3
from sexpr import let_groups, parse, render, wrap

CASES = ('positive', 'invalid_return', 'omitted_last_cell_clip')
QUERY = '04-core_to_final_image_return_abort_and_caller_bytes.smt2'
DECLARATIONS = [
    '(declare-fun initial_rsp () (_ BitVec 64))',
    '(declare-fun initial_caller_bytes () (Array (_ BitVec 64) (_ BitVec 8)))',
    '(declare-fun abi_word_0 () (_ BitVec 64))',
    '(declare-fun abi_word_1 () (_ BitVec 64))',
    '(declare-fun abi_word_2 () (_ BitVec 64))']


def sha(raw):
    return hashlib.sha256(raw.encode() if isinstance(raw, str) else raw).hexdigest()


def fingerprint(value):
    return sha(value.sexpr())


def declarations():
    return {'initial_rsp': z3.BitVec('initial_rsp', 64),
            'initial_caller_bytes': z3.Array('initial_caller_bytes', z3.BitVecSort(64), z3.BitVecSort(8)),
            **{'abi_word_' + str(i): z3.BitVec('abi_word_' + str(i), 64) for i in range(3)}}


def nodes(value):
    seen, stack = set(), [value]
    while stack:
        item = stack.pop()
        if item.get_id() in seen:
            continue
        seen.add(item.get_id())
        yield item
        stack.extend(reversed(item.children()))


def nonlinear_count(value):
    return sum(n.decl().kind() == z3.Z3_OP_BMUL and
               sum(not z3.is_bv_value(c) for c in n.children()) > 1 for n in nodes(value))


def occurrence_count(value, target):
    return sum(n.eq(target) for n in nodes(value))


def substitute(value, pairs):
    return z3.substitute(value, *pairs)


def abstract_root_first(value, mapping):
    memo = {}

    def visit(item):
        index = item.get_id()
        if index not in memo:
            if index in mapping:
                memo[index] = mapping[index]
            elif item.num_args() == 0:
                memo[index] = item
            else:
                memo[index] = item.decl()(*[visit(c) for c in item.children()])
        return memo[index]

    return visit(value)


class Subject:
    def __init__(self, root, case, decls):
        self.case, self.decls = case, decls
        self.path = root / (case + '_queries') / QUERY
        self.raw = self.path.read_bytes()
        forms = parse(self.raw.decode())
        if [render(x) for x in forms[:5]] != DECLARATIONS:
            raise ValueError('original declaration schema differs')
        if len(forms) != 10 or forms[-1] != ['check-sat'] or any(
                f[0] != 'assert' or len(f) != 2 for f in forms[5:9]):
            raise ValueError('original four-assertion command schema differs')
        self.groups, self.body = let_groups(forms[8][1])
        self.bindings = {name: value for group in self.groups for name, value in group}
        self.assertions = list(z3.parse_smt2_string('\n'.join(render(f) for f in forms[5:9]), decls=decls))
        if len(self.assertions) != 4:
            raise ValueError('exactly four original assertions required')
        self.assumptions, self.goal = self.assertions[:3], self.assertions[3]

    def term(self, expression, boolean=False, width=64):
        if isinstance(expression, str) and expression not in self.bindings:
            expression = parse(expression)[0]
        probe = z3.Bool('__closed59_probe_bool') if boolean else z3.BitVec('__closed59_probe_word', width)
        assertion = ['assert', wrap(self.groups, ['=', expression, str(probe)])]
        values = list(z3.parse_smt2_string(render(assertion), decls={**self.decls, str(probe): probe}))
        if len(values) != 1 or values[0].decl().kind() != z3.Z3_OP_EQ or not values[0].arg(1).eq(probe):
            raise ValueError('exact term extraction failed')
        return values[0].arg(0)

    def returns(self):
        goal = self.goal
        if goal.decl().kind() != z3.Z3_OP_OR or goal.num_args() != 3:
            raise ValueError('complete original mismatch shape differs')
        live = goal.arg(1)
        if live.decl().kind() != z3.Z3_OP_AND or live.num_args() != 2:
            raise ValueError('original non-abort mismatch differs')
        difference = live.arg(1)
        if difference.decl().kind() != z3.Z3_OP_DISTINCT or difference.num_args() != 2:
            raise ValueError('original return mismatch differs')
        if any(not z3.is_bv(x) or x.size() != 64 for x in difference.children()):
            raise ValueError('original word64 return values required')
        return tuple(difference.children())
