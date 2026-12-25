"""Exact AST proposals. Only run.py authorizes a rewrite after UNSAT."""
import hashlib
import z3
from sexpr import let_groups, parse, render, wrap

CASES = ('positive', 'wrong_risk_multiplier', 'wrong_invalid_return')
QUERY = '04-core_to_final_image_return_abort_and_caller_bytes.smt2'
EXPECTED_DECLARATIONS = [
    '(declare-fun initial_rsp () (_ BitVec 64))',
    '(declare-fun initial_caller_bytes () (Array (_ BitVec 64) (_ BitVec 8)))',
    '(declare-fun abi_word_2 () (_ BitVec 64))',
    '(declare-fun abi_word_1 () (_ BitVec 64))',
    '(declare-fun abi_word_0 () (_ BitVec 64))',
]


def sha(value):
    return hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest()


def fingerprint(expr):
    return sha(expr.sexpr())


def declarations():
    return {
        'initial_rsp': z3.BitVec('initial_rsp', 64),
        'initial_caller_bytes': z3.Array('initial_caller_bytes', z3.BitVecSort(64), z3.BitVecSort(8)),
        **{f'abi_word_{i}': z3.BitVec(f'abi_word_{i}', 64) for i in range(3)},
    }


def nodes(expr):
    seen, stack = set(), [expr]
    while stack:
        item = stack.pop()
        if item.get_id() in seen:
            continue
        seen.add(item.get_id())
        yield item
        stack.extend(reversed(item.children()))


def nonlinear_count(expr):
    return sum(item.decl().kind() == z3.Z3_OP_BMUL and sum(not z3.is_bv_value(c) for c in item.children()) > 1 for item in nodes(expr))


def occurrence_count(expr, target):
    return sum(item.eq(target) for item in nodes(expr))


class Subject:
    def __init__(self, root, case, decls):
        self.case, self.decls = case, decls
        self.path = root / (case + '_queries') / QUERY
        self.raw = self.path.read_bytes()
        forms = parse(self.raw.decode())
        if [render(x) for x in forms[:5]] != EXPECTED_DECLARATIONS:
            raise ValueError('declaration schema changed')
        if len(forms) != 10 or forms[-1] != ['check-sat']:
            raise ValueError('fixed SMT command count')
        if any(x[0] != 'assert' or len(x) != 2 for x in forms[5:9]):
            raise ValueError('fixed assertions')
        self.groups, self.body = let_groups(forms[8][1])
        self.bindings = {name: value for group in self.groups for name, value in group}
        self.assertions = list(z3.parse_smt2_string('\n'.join(render(x) for x in forms[5:9]), decls=decls))
        if len(self.assertions) != 4:
            raise ValueError('four assertions after parsing')
        self.assumptions, self.goal = self.assertions[:3], self.assertions[3]

    def term(self, expression, boolean=False):
        if isinstance(expression, str) and expression not in self.bindings:
            expression = parse(expression)[0]
        probe = z3.Bool('__lemma_probe_bool') if boolean else z3.BitVec('__lemma_probe_word', 64)
        assertion = ['assert', wrap(self.groups, ['=', expression, str(probe)])]
        parsed = list(z3.parse_smt2_string(render(assertion), decls={**self.decls, str(probe): probe}))
        if len(parsed) != 1 or parsed[0].decl().kind() != z3.Z3_OP_EQ or not parsed[0].arg(1).eq(probe):
            raise ValueError('term extraction')
        return parsed[0].arg(0)

    def concrete_pairs(self):
        b = self.bindings
        raw = [
            ('upper_hinge', b['a!26'][2], 'a!7'),
            ('lower_hinge', b['a!23'][2], 'a!10'),
            ('middle_hinge', 'a!28', b['a!13'][2]),
            ('absolute_word', b['a!34'][1], b['a!11'][1]),
            ('trade_direction', ['ite', 'a!31', '#x0000000000000005', '#x0000000000000004'], ['ite', 'a!4', '#x0000000000000004', '#x0000000000000005']),
            ('admitted_mask', 'a!20', ['bvor', 'a!1', 'a!2', 'a!3']),
        ]
        return [(name, self.term(left), self.term(right)) for name, left, right in raw]


def exact_substitute(expr, pairs):
    return z3.substitute(expr, *pairs)


def _linear_form(expr, atoms):
    """Proposal filter only; equality authorization still requires SMT UNSAT."""
    mod = 1 << 64
    if not z3.is_bv(expr) or expr.size() != 64:
        raise ValueError('linear form requires word64')
    if z3.is_bv_value(expr):
        return {'#constant': expr.as_long()}
    kind, children = expr.decl().kind(), expr.children()
    terms = None
    if kind == z3.Z3_OP_BADD:
        terms = [(1, child) for child in children]
    elif kind == z3.Z3_OP_BSUB and len(children) == 2:
        terms = [(1, children[0]), (-1, children[1])]
    elif kind == z3.Z3_OP_BNEG and len(children) == 1:
        terms = [(-1, children[0])]
    elif kind == z3.Z3_OP_BMUL:
        coefficient, nonconstant = 1, []
        for child in children:
            if z3.is_bv_value(child):
                coefficient = coefficient * child.as_long() % mod
            else:
                nonconstant.append(child)
        if not nonconstant:
            return {'#constant': coefficient}
        if len(nonconstant) == 1:
            terms = [(coefficient, nonconstant[0])]
    if terms is None:
        key = expr.sexpr()
        atoms[key] = expr
        return {key: 1}
    result = {}
    for coefficient, child in terms:
        for key, value in _linear_form(child, atoms).items():
            result[key] = (result.get(key, 0) + coefficient * value) % mod
    return {key: value for key, value in result.items() if value}


def equality_normal_form(eq, atoms):
    if eq.decl().kind() != z3.Z3_OP_EQ or eq.num_args() != 2:
        raise ValueError('expected equality')
    values = _linear_form(eq.arg(0), atoms)
    for key, value in _linear_form(eq.arg(1), atoms).items():
        values[key] = (values.get(key, 0) - value) % (1 << 64)
    normal = tuple(sorted((key, value) for key, value in values.items() if value))
    negative = tuple((key, -value % (1 << 64)) for key, value in normal)
    return min(normal, negative)


def abstract_root_first(expr, atom_map):
    memo = {}

    def visit(item):
        identity = item.get_id()
        if identity in memo:
            return memo[identity]
        if identity in atom_map:
            result = atom_map[identity]
        elif item.num_args() == 0:
            result = item
        else:
            result = item.decl()(*[visit(child) for child in item.children()])
        memo[identity] = result
        return result

    return visit(expr)


def strict_proposal(condition):
    if condition.decl().kind() != z3.Z3_OP_AND or condition.num_args() != 2:
        raise ValueError('strict condition structure')
    compare, unequal = condition.children()
    if compare.decl().kind() != z3.Z3_OP_ULEQ or unequal.decl().kind() != z3.Z3_OP_NOT:
        raise ValueError('strict condition kind')
    old_eq = unequal.arg(0)
    x, y = compare.children()
    new_eq = x == y
    atoms = {}
    if equality_normal_form(old_eq, atoms) != equality_normal_form(new_eq, atoms):
        raise ValueError('modular equality proposal not congruent')
    atom_items = [(key, atoms[key]) for key in sorted(atoms)]
    placeholders = [z3.BitVec('ring_atom_' + str(i), 64) for i in range(len(atom_items))]
    mapping = {item.get_id(): placeholder for (_, item), placeholder in zip(atom_items, placeholders)}
    old_abstract = abstract_root_first(old_eq, mapping)
    new_abstract = abstract_root_first(new_eq, mapping)
    restore = [(placeholder, item) for (_, item), placeholder in zip(atom_items, placeholders)]
    if not exact_substitute(old_abstract, restore).eq(old_eq) or not exact_substitute(new_abstract, restore).eq(new_eq):
        raise ValueError('abstract instantiation not identical')
    proof_goal = z3.Not(old_abstract == new_abstract)
    if nonlinear_count(proof_goal):
        raise ValueError('nonlinear variable product remains in ring lemma')
    intermediate = exact_substitute(condition, [(old_eq, new_eq)])
    if not intermediate.eq(z3.And(z3.ULE(x, y), z3.Not(x == y))):
        raise ValueError('strict schema instance not exact')
    return {
        'old_equality': old_eq, 'new_equality': new_eq,
        'abstract_old': old_abstract, 'abstract_new': new_abstract,
        'proof_goal': proof_goal, 'intermediate': intermediate,
        'replacement': z3.ULT(x, y), 'x': x, 'y': y,
        'atoms': [(fingerprint(item), str(placeholder)) for (_, item), placeholder in zip(atom_items, placeholders)],
    }
