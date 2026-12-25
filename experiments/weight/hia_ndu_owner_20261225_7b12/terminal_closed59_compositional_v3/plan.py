"""Eighteen bounded unconditional lemmas and exact checked AST instances."""
import z3
from ast_tools import abstract_root_first, fingerprint, nonlinear_count, nodes, occurrence_count, substitute

S = 65536
C = 5 * S * S
LEMMA_ORDER = (
    'fee_order', 'admitted_mask', 'direction', 'center64', 'center35', 'center_clamp', 'last_cell',
    'ITE64_complement', 'ITE35_complement', 'lower_score_low_projection', 'upper_score_low_projection',
    'word_highlow_LE', 'word_highlow_GE', 'lower_modular_equality', 'upper_modular_equality',
    'AND3_grouping', 'unsigned_strict_greater', 'unsigned_strict_less')


def ordered_eq(left, right):
    """Construct the requested BV equality order without reflected Python dispatch."""
    if not z3.is_bv(left) or not z3.is_bv(right) or not left.sort().eq(right.sort()):
        raise ValueError('ordered equality requires same-sort bit-vector operands')
    result = z3.ExprRef.__eq__(left, right)
    if (result.decl().kind() != z3.Z3_OP_EQ or result.num_args() != 2
            or not result.arg(0).eq(left) or not result.arg(1).eq(right)):
        raise ValueError('explicit equality constructor changed operand AST order')
    return result


class Rule:
    def __init__(self, name, equations, variables, record):
        if record['result'] != 'unsat' or record['assumption_sha256']:
            raise ValueError('unconditional UNSAT required before rule construction')
        self.name, self.equations, self.variables, self.record = name, equations, variables, record

    def instance(self, index=0, arguments=()):
        if len(arguments) != len(self.variables):
            raise ValueError('exact universal-rule arity required')
        pairs = list(zip(self.variables, arguments))
        left, right = self.equations[index]
        return {'left': substitute(left, pairs), 'right': substitute(right, pairs),
                'rule': self, 'equation_index': index, 'arguments': tuple(arguments)}


def prove(rnd, name, equations, variables=(), *, projection_family=False):
    if name != LEMMA_ORDER[len(rnd.data['lemmas'])]:
        raise ValueError('fixed unconditional lemma order')
    if not equations or any(left.sort() != right.sort() for left, right in equations):
        raise ValueError('typed equality family required')
    goal = z3.Not(z3.And(*[left == right for left, right in equations]))
    if nonlinear_count(goal) and not projection_family:
        raise ValueError('nonlinear products permitted only in the explicit low-projection family')
    if projection_family and (name not in ('lower_score_low_projection', 'upper_score_low_projection') or len(equations) != 1 or variables):
        raise ValueError('one fixed concrete score-projection equation required')
    rnd.put('lemma_' + name + '.EQUATIONS.json', {
        'name': name, 'equations': [{'left': fingerprint(l), 'right': fingerprint(r)} for l, r in equations],
        'variables': [{'name': str(v), 'sort': str(v.sort())} for v in variables],
        'goal_sha256': fingerprint(goal), 'all_equations_jointly_required': True,
        'projection_family_has_explicit_shared_multiplication_before_solver_simplification': projection_family,
        'no_rewrite_authorized_yet': True})
    record, _ = rnd.check('lemma_' + name, goal, [], 'lemma')
    rnd.data['lemmas'].append(record)
    rnd.snapshot()
    if record['result'] != 'unsat':
        raise RuntimeError('unproved lemma, so no further rewrite: ' + name)
    return Rule(name, equations, tuple(variables), record)


class Rewrite:
    def __init__(self, subject, rnd):
        self.subject, self.rnd, self.goal, self.history = subject, rnd, subject.goal, []

    def translate(self, expr):
        for pairs in self.history:
            expr = substitute(expr, pairs)
        return expr

    def term(self, expr, boolean=False, width=64):
        return self.translate(self.subject.term(expr, boolean=boolean, width=width))

    def apply(self, kind, instances):
        if not instances or len(self.rnd.data['transformations']) >= 96:
            raise ValueError('bounded nonempty exact rewrite step required')
        pairs, records = [], []
        for item in instances:
            rule = item['rule']
            verified = rule.instance(item['equation_index'], item['arguments'])
            if not verified['left'].eq(item['left']) or not verified['right'].eq(item['right']):
                raise ValueError('universal-rule instance changed')
            count = occurrence_count(self.goal, item['left'])
            if count < 1:
                raise ValueError('authorized exact left AST absent: ' + kind)
            pairs.append((item['left'], item['right']))
            records.append({'rule': rule.name, 'equation_index': item['equation_index'],
                'left': fingerprint(item['left']), 'right': fingerprint(item['right']),
                'arguments': [fingerprint(a) for a in item['arguments']],
                'AST_occurrences_before_step': count, 'proof_query': rule.record['query']['sha256']})
        before = fingerprint(self.goal)
        self.goal = substitute(self.goal, pairs)
        self.history.append(pairs)
        self.rnd.data['transformations'].append({'kind': kind, 'before': before,
            'after': fingerprint(self.goal), 'rules': records})
        self.rnd.snapshot()


def require_instance(item, left, right=None):
    if not item['left'].eq(left) or (right is not None and not item['right'].eq(right)):
        raise ValueError('actual exact AST does not instantiate proved rule')
    return item


def complement_ites(ctx, rules, phase):
    for iteration in range(32):
        instances = []
        for node in nodes(ctx.goal):
            if (node.decl().kind() == z3.Z3_OP_ITE and z3.is_bv(node) and node.size() in (35, 64)
                    and node.arg(0).decl().kind() == z3.Z3_OP_NOT):
                item = rules[node.size()].instance(arguments=(node.arg(0).arg(0), node.arg(1), node.arg(2)))
                instances.append(require_instance(item, node))
        if not instances:
            return
        ctx.apply(phase + '_ITE_pass_' + str(iteration), instances)
    raise ValueError('frozen ITE rewrite pass limit reached')


def abstract_equality(rnd, name, left, right, atoms):
    if len(atoms) != 2 or atoms[0].eq(atoms[1]) or any(not z3.is_bv(a) or a.size() != 64 for a in atoms):
        raise ValueError('two distinct whole-word atoms required')
    variables = tuple(z3.BitVec(name + '_word_' + str(i), 64) for i in range(2))
    mapping = {a.get_id(): v for a, v in zip(atoms, variables)}
    aleft, aright = abstract_root_first(left, mapping), abstract_root_first(right, mapping)
    restore = list(zip(variables, atoms))
    if not substitute(aleft, restore).eq(left) or not substitute(aright, restore).eq(right):
        raise ValueError('whole-word abstraction does not restore exact original AST')
    permitted = {v.get_id() for v in variables}
    for node in nodes(z3.And(aleft, aright)):
        if node.decl().kind() == z3.Z3_OP_UNINTERPRETED and node.get_id() not in permitted:
            raise ValueError('unabstracted ABI input in modular equality lemma')
    rnd.put('lemma_' + name + '.ABSTRACTION.json', {
        'concrete_left': fingerprint(left), 'concrete_right': fingerprint(right),
        'abstract_left': fingerprint(aleft), 'abstract_right': fingerprint(aright),
        'atoms': [{'concrete': fingerprint(a), 'variable': str(v)} for a, v in zip(atoms, variables)],
        'both_restorations_exact_Z3_AST_equal': True, 'unsigned_inequality_moved_across_modular_sum': False})
    return prove(rnd, name, [(aleft, aright)], variables).instance(arguments=atoms)


def execute_plan(subject, rnd):
    t = subject.term
    fee = ['or', ['not', ['bvule', 'abi_word_1', 'abi_word_2']], ['=', 'abi_word_2', 'abi_word_1']]
    base = [
        ('fee_order', t(fee, True), t(['bvule', 'abi_word_2', 'abi_word_1'], True)),
        ('admitted_mask', t('a!30'), t(['bvor', 'a!1', 'a!2', 'a!3'])),
        ('direction', t('a!33', True), z3.Not(t(['and', 'a!4', 'a!5'], True))),
        ('center64', t('a!34'), t('a!6')),
        ('center35', t('a!39', width=35), t('a!10', width=35)),
        ('center_clamp', t('a!48', True), z3.Not(t('a!16', True))),
        ('last_cell', t('a!52', True), z3.Not(t('a!18', True)))]
    base_rules = [prove(rnd, name, [(left, right)]) for name, left, right in base]
    ite_rules = {}
    for width in (64, 35):
        condition = z3.Bool('ITE_condition_' + str(width))
        x, y = z3.BitVecs('ITE_x_%d ITE_y_%d' % (width, width), width)
        ite_rules[width] = prove(rnd, 'ITE%d_complement' % width,
            [(z3.If(z3.Not(condition), x, y), z3.If(condition, y, x))], (condition, x, y))
    ctx = Rewrite(subject, rnd)
    ctx.apply('seven_unconditional_original_word_relations', [rule.instance() for rule in base_rules])
    complement_ites(ctx, ite_rules, 'initial')
    smin = t(['bvadd', '#xfffffffffff90000', ['bvmul', '#x0000000000070000', 'a!6'], 'a!8'])
    smax = t('a!21')
    lower_low = subject.bindings['a!13'][2][1]
    projections = [('lower_score_low_projection', t(lower_low, width=35), z3.Extract(34, 0, smin)),
                   ('upper_score_low_projection', t('a!24', width=35), z3.Extract(34, 0, smax))]
    projection_instances = []
    for name, left, right in projections:
        projection = prove(rnd, name, [(left, right)], projection_family=True)
        projection_instances.append(require_instance(projection.instance(),
                                    ctx.translate(left), ctx.translate(right)))
    ctx.apply('proved_low35_projection_family', projection_instances)
    word = z3.BitVec('highlow_word', 64)
    high_zero = ordered_eq(z3.Extract(63, 35, word), z3.BitVecVal(0, 29))
    lo, constant, low_constant = z3.Extract(34, 0, word), z3.BitVecVal(C, 64), z3.BitVecVal(C, 35)
    le_rule = prove(rnd, 'word_highlow_LE',
        [(z3.And(high_zero, z3.ULE(lo, low_constant)), z3.ULE(word, constant))], (word,))
    ge_rule = prove(rnd, 'word_highlow_GE',
        [(z3.Or(z3.Not(high_zero), z3.ULE(low_constant, lo)), z3.UGE(word, constant))], (word,))
    lower_not_equal = ctx.term('a!43', True)
    if lower_not_equal.decl().kind() != z3.Z3_OP_NOT:
        raise ValueError('original lower modular inequality shape')
    lower_eq = abstract_equality(rnd, 'lower_modular_equality', lower_not_equal.arg(0), ordered_eq(smin, constant),
                                (t(['bvmul', '#x0000000000070000', 'a!6']), t('a!8')))
    upper_eq = abstract_equality(rnd, 'upper_modular_equality', ctx.term('a!62', True), ordered_eq(smax, constant),
                                (t(subject.bindings['a!21'][1]), t(subject.bindings['a!21'][2])))
    p, q, r = z3.Bools('AND_first AND_second AND_last')
    group = prove(rnd, 'AND3_grouping', [(z3.And(p, q, r), z3.And(z3.And(p, q), r))], (p, q, r))
    x, y = z3.BitVecs('strict_x strict_y', 64)
    greater = prove(rnd, 'unsigned_strict_greater',
        [(z3.And(z3.UGE(x, y), z3.Not(x == y)), z3.Not(z3.ULE(x, y)))], (x, y))
    lesser = prove(rnd, 'unsigned_strict_less',
        [(z3.And(z3.ULE(x, y), z3.Not(x == y)), z3.Not(z3.UGE(x, y)))], (x, y))
    native_high = ctx.term('a!63').arg(0)
    if native_high.decl().kind() != z3.Z3_OP_AND or native_high.num_args() != 3:
        raise ValueError('three-part original upper machine condition required')
    ctx.apply('group_original_upper_machine_condition',
              [require_instance(group.instance(arguments=tuple(native_high.children())), native_high)])
    native_lower, native_high = ctx.term('a!44').arg(0), ctx.term('a!63').arg(0)
    if native_lower.decl().kind() != z3.Z3_OP_AND or native_lower.num_args() != 2 or native_high.num_args() != 2:
        raise ValueError('binary grouped machine conditions required')
    ctx.apply('four_exact_instances_of_whole_word_comparisons', [
        require_instance(le_rule.instance(arguments=(smin,)), ctx.term('a!13', True)),
        require_instance(ge_rule.instance(arguments=(smin,)), native_lower.arg(0)),
        require_instance(ge_rule.instance(arguments=(smax,)), ctx.term('a!25', True)),
        require_instance(le_rule.instance(arguments=(smax,)), native_high.arg(0))])
    ctx.apply('two_whole_word_modular_equality_instances', [lower_eq, upper_eq])
    ctx.apply('strict_unsigned_machine_conditions', [
        require_instance(greater.instance(arguments=(smin, constant)), ctx.term('a!44').arg(0)),
        require_instance(lesser.instance(arguments=(smax, constant)), ctx.term('a!63').arg(0))])
    complement_ites(ctx, ite_rules, 'final')
    if tuple(record['name'][6:] for record in rnd.data['lemmas']) != LEMMA_ORDER:
        raise ValueError('all eighteen fixed lemmas required')
    return ctx.goal
