"""Fixed public T6 paired episodes using complete Fit53 snapshots and original Actor.

The evaluator alone sees the latent tape and true deadline-six label. The Actor
receives the original public schedule and causal task state. This is a bounded
software qualification with exposed seeds, not fresh statistical evidence.
"""
from fractions import Fraction as F
from pathlib import Path
from types import SimpleNamespace
import copy
import hashlib
import json
import math
import numpy as np

from common import read
from original import load_context
from numeric_identity import current as current_numeric
from .fit53_storage import decode, TENSOR_MAP
from .fit53_constants import FIXTURE, INPUT_PINS

ROOT = Path(__file__).resolve().parents[2]
COUNTERS = {"episodes": 0, "forwards": 0, "checkpoint_parses": 0,
            "pairs": 0, "latent_tapes": 0, "random_entropy_calls": 0}
TRACES = []
CONTEXT_COST = {}
_CONTEXT = None


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'),
                       allow_nan=False) + '\n').encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


OBJECTIVE = {"aggregation": "mean_complete_episode_utility",
             "task": "fit53_t6_full_f32_original_actor_v1",
             "fixture_sha256": digest(FIXTURE),
             "units": "terminal_correctness_reward_minus_original_accumulated_charges",
             "target": "true_hidden_sign_at_fixed_deadline_six",
             "execution_precision": "all_four_F32_storage_tensors_loaded_into_original_FP64_Actor"}


def closure_relative_files():
    source = ('source/weight_runtime/__init__.py',
              'source/weight_runtime/fit53_complete_episode.py',
              'source/weight_runtime/fit53_storage.py',
              'source/weight_runtime/fit53_constants.py',
              'source/weight_runtime/fit53_campaign.py',
              'source/numeric_identity.py', 'source/original.py',
              'source/common.py', 'source/limits.py', 'source/qualify_fit53.py',
              'source/gate-install/paired_ndu.py',
              'source/gate-install/ndu_gate.hepta',
              'source/gate-install/ndu_gate.so',
              'source/gate-install/qualification.json')
    return sorted(set(INPUT_PINS) | set(source))


def load_input(relative):
    return read(str(ROOT / relative), INPUT_PINS[relative], 1024 * 1024)


def verify_inputs():
    for relative in INPUT_PINS:
        load_input(relative)


def verify_numeric():
    expected = json.loads(load_input('inputs/NUMERIC_PROFILE_FROZEN.json'))
    if current_numeric(np) != expected:
        raise ValueError('DESKTOP_NUMERICAL_IDENTITY_CHANGED')


def initialize():
    global _CONTEXT
    if _CONTEXT is not None:
        return _CONTEXT
    verify_inputs()
    verify_numeric()
    pins = json.loads(load_input('inputs/original_sources/ORIGINAL_SOURCE_PINS.json'))
    pins = {k: {key: row[key] for key in ('bytes', 'sha256')} for k, row in pins.items()}
    ctx, Actor, planning, _audit, _holdout = load_context(
        np, ROOT / 'inputs/original_sources', pins, CONTEXT_COST)
    public = json.loads(load_input('inputs/public-world.json'))
    template = json.loads(load_input('inputs/PHYSICAL_TEMPLATE.private.json'))
    if 'network' in template or template['family'] != 'renewal':
        raise ValueError('IMMUTABLE_PHYSICS_TEMPLATE')
    ctx.ns['validate_public'](public)
    # The learned law uses only frozen non-network deployment tables. It does
    # not depend on either policy's changed continuation or belief head.
    physics = SimpleNamespace(family=template['family'], n_grid=int(template['n_grid']),
        artifact=template, tables={(r['dt'], r['drive']): np.asarray(r['matrix'], dtype=np.float64)
                                  for r in template['core']['tables']})
    learned = planning['OwnTableLaw'](physics, ctx)
    confusion = np.asarray(template['confusion'], dtype=np.float64)
    # Every path has <=3 READs, <=6 REPAIRs and <=6 timed transitions.
    # This generous analytic envelope is below one unit for the frozen world.
    max_cost = (3 * max(map(F, public['read_price'])) + 6 * F(public['repair_price'])
                + F(public['latency_price']) * sum(map(F, public['duration']), F()))
    if not max_cost < F(3, 4):
        raise ValueError('PREDECLARED_UTILITY_ENVELOPE')
    _CONTEXT = (ctx, Actor, public, template,
                {'independent': ctx.law, 'learned': learned}, confusion)
    return _CONTEXT


def parameters(raw):
    result = decode(raw)
    COUNTERS['checkpoint_parses'] += 1
    if COUNTERS['checkpoint_parses'] > 257:
        raise ValueError('CHECKPOINT_PARSE_BUDGET')
    return result


def quantile(seed, tag):
    raw = canonical({'namespace': FIXTURE['tape_namespace'], 'seed': seed, 'tag': tag})
    integer = int.from_bytes(hashlib.sha256(raw).digest(), 'big')
    return F(2 * integer + 1, 1 << 257)


def categorical(probabilities, seed, tag):
    values = [F(float(v)) for v in probabilities]
    total = sum(values, F())
    if not values or any(v < 0 for v in values) or abs(total - 1) > F(1, 10**10):
        raise ValueError('STOCHASTIC_ROW_BOUND')
    # Normalize the stored binary64 row exactly as rationals, avoiding a
    # floating-point cumulative sum or an unaccounted final-bin correction.
    target = quantile(seed, tag) * total
    cumulative = F()
    for index, probability in enumerate(values):
        cumulative += probability
        if target < cumulative:
            return index
    raise ValueError('CATEGORICAL_TOTAL')


def latent_tape(seed):
    ctx, Actor, public, template, laws, confusion = initialize()
    law_name = 'independent' if seed % 2 == 0 else 'learned'
    law = laws[law_name]
    latent = [categorical(law.initial_mass(public['prior_distance']), seed, 'initial')]
    observations, failures = [], []
    for tick in range(6):
        matrix = law.transition(public['duration'][tick], public['drive'][tick])
        latent.append(categorical(matrix[latent[-1]], seed, 'transition-' + str(tick + 1)))
        emission = law.emission(public['reliability'][tick], confusion)[latent[-1]]
        observations.append(categorical(emission, seed, 'observation-' + str(tick + 1)))
        failures.append(quantile(seed, 'failure-' + str(tick + 1)) < F(public['failure_probability']))
    COUNTERS['latent_tapes'] += 1
    if COUNTERS['latent_tapes'] > 128:
        raise ValueError('LATENT_TAPE_BUDGET')
    return {'law': law_name, 'latent': latent, 'observations': observations,
            'failures': failures, 'deadline_label': int(law.positive[latent[6]])}


def episode(raw, tape):
    ctx, Actor, public, template, _laws, _confusion = initialize()
    model = copy.deepcopy(template)
    model['network'] = parameters(raw)
    actor = Actor(model)
    if (set(actor.network) != {'w1', 'b1', 'w2', 'b2'} or
            sum(v.size for v in actor.network.values()) != 4324 or
            any(v.dtype != np.float64 for v in actor.network.values())):
        raise ValueError('COMPLETE_ORIGINAL_FP64_ACTOR_REQUIRED')
    state, trace = ctx.initial(public), []
    for step in range(7):
        if state['terminal']:
            break
        before = copy.deepcopy(state)
        output = actor.predict(public, state)
        if state != before:
            raise ValueError('ACTOR_MUTATED_TASK_STATE')
        q = np.asarray(output['q'], dtype=np.float64)
        mask = np.asarray(ctx.legal(public, state), dtype=bool)
        if q.shape != (6,) or not np.isfinite(q).all() or not mask.any():
            raise ValueError('ORIGINAL_ACTOR_Q_DOMAIN')
        action = int(np.where(mask, q, -np.inf).argmax())
        due = ctx.due_request(public, state, action)
        completion = None
        if due is not None:
            completion = ({'failure': True, 'observation_tick': due} if tape['failures'][due - 1]
                          else {'observation': tape['observations'][due - 1], 'observation_tick': due})
        trace.append({'state': before, 'legal': mask.tolist(), 'q': q.tolist(),
                      'belief': output['belief'], 'logit': output['logit'],
                      'action': action, 'due': due, 'completion': completion})
        state = ctx.successor(public, state, action, completion)
        COUNTERS['forwards'] += 1
        if COUNTERS['forwards'] > 1792:
            raise ValueError('ACTOR_CALL_BUDGET')
    if not state['terminal']:
        raise ValueError('COMPLETE_EPISODE_REQUIRED')
    value = ctx.ns['evaluate_terminal'](state, tape['deadline_label'])
    utility = float(value['utility'])
    if not math.isfinite(utility) or not -2 <= utility <= 1:
        raise ValueError('UTILITY_PREDECLARED_BOUND')
    if {k: v for k, v in model.items() if k != 'network'} != template:
        raise ValueError('PHYSICS_TEMPLATE_MUTATED')
    COUNTERS['episodes'] += 1
    if COUNTERS['episodes'] > 256:
        raise ValueError('EPISODE_BUDGET')
    return str(F(utility)), {'snapshot_sha256': hashlib.sha256(raw).hexdigest(),
        'steps': trace, 'terminal': state, 'terminal_metrics': value,
        'utility_exact_from_binary64': str(F(utility))}


def evaluate(baseline, candidate, seed, objective):
    if objective != OBJECTIVE or type(seed) is not int or not 0 <= seed < 128:
        raise ValueError('FROZEN_PUBLIC_SOFTWARE_QUALIFICATION_ONLY')
    if seed != COUNTERS['pairs']:
        raise ValueError('PREDECLARED_SEED_ORDER')
    tape = latent_tape(seed)
    base, base_trace = episode(baseline, tape)
    child, child_trace = episode(candidate, tape)
    TRACES.append({'seed': seed, 'tape': tape, 'baseline': base_trace, 'candidate': child_trace})
    COUNTERS['pairs'] += 1
    return {'baseline_utility': base, 'candidate_utility': child}
