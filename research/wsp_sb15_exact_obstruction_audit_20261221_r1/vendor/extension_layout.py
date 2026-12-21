"""Versioned five-observable, three-channel extension; no import-time analysis."""
import copy
import gzip
import json
import math
import struct
from fractions import Fraction as F
from saved_bytes_io import need, canonical, sha
from q147_linear import model_q_bytes, nonq_canonical

Q_BASE = 147
FEATURES = ('belief_margin', 'remaining_eighths', 'forecast_change',
            'belief_x_remaining', 'forecast_change_x_remaining')
CHANNEL_ACTIONS = (1, 2, 3)
WEIGHTS = 162
DIMENSION = 163
BOX = F(1, 8)
GAMMA = F(1, 1 << 20)
STORED_MARGIN = F(1, 1 << 21)
SCHEMA = 'joint-policy-semantic-q-v1'


def centers(system):
    return model_q_bytes(system.models['r3']) + bytes(15 * 8)


def extension_column(action, feature):
    need(action in CHANNEL_ACTIONS and 0 <= feature < 5, 'declared extension coordinate')
    return 147 + (action - 1) * 5 + feature


def inward_box(center_raw):
    need(len(center_raw) == 162 * 8, 'complete physical center')
    out = []
    for (v,) in struct.iter_unpack('<d', center_raw):
        need(math.isfinite(v), 'finite center')
        c = F(v)
        lower, upper = c - BOX, c + BOX
        lo, hi = float(lower), float(upper)
        if F(lo) < lower:
            lo = math.nextafter(lo, math.inf)
        if F(hi) > upper:
            hi = math.nextafter(hi, -math.inf)
        need(lower <= F(lo) <= c <= F(hi) <= upper, 'exact inward common L-infinity box')
        out.append([lo, hi])
    return out


def parameter_bytes(wrapper, system):
    need(set(wrapper) == {'schema', 'base_policy', 'semantic_q_extension'}, 'closed wrapper schema')
    need(wrapper['schema'] == SCHEMA, 'explicit new family, not legacy Joint196')
    base, ext = wrapper['base_policy'], wrapper['semantic_q_extension']
    need(set(ext) == {'feature_contract', 'feature_source_sha256', 'feature_order',
                     'channel_actions', 'weights_f64', 'numeric_contract', 'new_parameters'},
         'closed semantic extension')
    need(ext['feature_contract'] == 'saved-observables-q5-bank1-bank7-six-tick.v1'
         and ext['feature_source_sha256'] == system.p['feature_source_sha256']
         and ext['feature_order'] == list(FEATURES)
         and ext['channel_actions'] == list(CHANNEL_ACTIONS)
         and ext['numeric_contract'] == 'base-numpy-tail-then-python-sequential-five-products.v1'
         and ext['new_parameters'] == 15, 'fixed feature and execution semantics')
    need(nonq_canonical(base) == system.nonq, 'all original non-Q bytes preserved')
    v = ext['weights_f64']
    need(type(v) is list and len(v) == 3 and all(type(row) is list and len(row) == 5 for row in v),
         'exact three by five extension')
    flat = [float(x) for row in v for x in row]
    need(all(math.isfinite(x) for x in flat), 'finite F64 extension')
    return model_q_bytes(base) + struct.pack('<15d', *flat)


def freeze_candidate(system, raw, writer):
    need(type(raw) is bytes and len(raw) == 162 * 8, 'unique complete physical point')
    values = struct.unpack('<162d', raw)
    need(all(math.isfinite(x) for x in values), 'finite unique point')
    base = copy.deepcopy(system.models['r3'])
    for a in range(3):
        base['network']['w2'][a] = list(values[49*a:49*a+48])
        base['network']['b2'][a] = values[49*a+48]
    wrapper = {'schema': SCHEMA, 'base_policy': base, 'semantic_q_extension': {
        'feature_contract': 'saved-observables-q5-bank1-bank7-six-tick.v1',
        'feature_source_sha256': system.p['feature_source_sha256'],
        'feature_order': list(FEATURES), 'channel_actions': list(CHANNEL_ACTIONS),
        'weights_f64': [list(values[147+5*a:152+5*a]) for a in range(3)],
        'numeric_contract': 'base-numpy-tail-then-python-sequential-five-products.v1',
        'new_parameters': 15}}
    need(parameter_bytes(wrapper, system) == raw, 'complete actual parameter identity')
    packed = gzip.compress(canonical(wrapper), compresslevel=6, mtime=0)
    identity = writer.raw_write('CANDIDATE_SEMANTIC_MODEL.private.json.gz', packed)
    reload = json.loads(gzip.decompress(packed))
    need(parameter_bytes(reload, system) == raw, 'gzip reload preserves all F64 words')
    writer.write('CANDIDATE_SCHEMA_SCOPE.json', {'schema': SCHEMA,
        'base_Q_parameters': 147, 'additional_parameters': 15, 'head_total_including_Belief': 211,
        'legacy_joint196_owner_qualified_for_this_wrapper': False,
        'native_or_F32_or_production_qualified': False,
        'live_pointer_changed': False, 'complete_artifact': identity})
    return reload, identity
