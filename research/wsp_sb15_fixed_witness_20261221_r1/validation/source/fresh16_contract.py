"""Pre-solve fixed validation design. Definitions only; never launch science."""
from fractions import Fraction as F
import json
import struct

ARMS = ('r3', 'f32_576', 'candidate_939b', 'semantic_q162')
CONTRASTS = tuple(('semantic_q162', baseline) for baseline in ARMS[:-1])
LAWS = ('learned', 'independent')
WORLD_COUNTS = {'iid': 8, 'ood': 8}
SEED_BASE = 202612210015
OOD_SEED_OFFSET = 1000003
PROPOSALS_PER_DOMAIN = 4096
NAMESPACE = 'wsp4e1f_sb15_validation16_20261221_r1'
KNOWN_COUNT = 4240


def need(condition, message):
    if not condition:
        raise ValueError(message)


def encode(value):
    if type(value) is F:
        return [hex(value.numerator), hex(value.denominator)]
    if isinstance(value, dict):
        return {k: encode(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [encode(v) for v in value]
    return value


def apply_semantic_extension(base_prediction, state, wrapper, observable_features):
    """After the original complete Actor call, use the frozen five-word order.

    The independent evaluation driver must count this separately, validate the
    complete wrapper first, and call the literal original masked first argmax.
    No old Joint196/native-owner admission is inherited by this wrapper.
    """
    need(set(base_prediction) == {'q', 'belief', 'logit', 'mass', 'bank'},
         'original complete Actor output')
    q = [float(x) for x in base_prediction['q']]
    bank = base_prediction['bank']
    need(len(q) == 6 and len(bank) == 9, 'fixed actual output dimensions')
    values = observable_features(state['tick'], struct.pack('<d', q[5]),
        struct.pack('<d', float(bank[1])), struct.pack('<d', float(bank[7])))
    phi = [struct.unpack('<d', bytes.fromhex(x))[0] for x in values['word_hex'][1:]]
    weights = wrapper['semantic_q_extension']['weights_f64']
    for action in range(1, 4):
        total = 0.0
        for j in range(5):
            term = float(weights[action-1][j]) * phi[j]
            total = total + term
        q[action] = q[action] + total
    return dict(base_prediction, q=q)


def summarize_complete(worlds):
    """A fixed finite evaluation report, not a new definition of global NDU."""
    need(len(worlds) == 16, 'no missing-world denominator reduction')
    for wi, world in enumerate(worlds):
        need(world['global_index'] == wi and world['split'] == ('iid' if wi < 8 else 'ood')
             and world['index'] == wi % 8, 'complete fixed world order')
        need(set(world['roots']) == set(LAWS), 'both original laws retained')
        for law in LAWS:
            need(set(world['roots'][law]) == set(ARMS)
                 and all(type(v) is F for v in world['roots'][law].values()),
                 'four complete exact root values')
    reports = {}
    for split in ('iid', 'ood'):
        group = [w for w in worlds if w['split'] == split]
        need(len(group) == 8, 'eight fixed physical worlds per domain')
        reports[split] = {}
        for law in LAWS:
            report = {'mean_root': {arm: sum((w['roots'][law][arm] for w in group), F(0))/8
                                    for arm in ARMS}, 'contrasts': {}}
            for candidate, baseline in CONTRASTS:
                ds = [w['roots'][law][candidate] - w['roots'][law][baseline] for w in group]
                report['contrasts'][baseline] = {'count': 8,
                    'all_deltas': ds, 'positive': sum(d > 0 for d in ds),
                    'equal': sum(d == 0 for d in ds), 'negative': sum(d < 0 for d in ds),
                    'mean': sum(ds, F(0))/8, 'minimum': min(ds), 'maximum': max(ds)}
            reports[split][law] = report
    versus939b = [w['roots'][law]['semantic_q162'] - w['roots'][law]['candidate_939b']
                 for w in worlds for law in LAWS]
    return encode({'schema': 'wsp.sb15.new16.fixed-root-report.v1', 'worlds': 16,
        'reports': reports, 'all_32_roots_non_decreasing_vs_939b': all(d >= 0 for d in versus939b),
        'any_root_strictly_better_vs_939b': any(d > 0 for d in versus939b),
        'statistical_generalization_or_global_NDU_claim': False,
        'quality_or_production_admission': False,
        'new_candidate_selection_or_repair_after_evaluation': False})
