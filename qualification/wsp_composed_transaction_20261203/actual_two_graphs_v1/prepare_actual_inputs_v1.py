"""Create fixed two-world composed requests from previously sealed bytes.

No optimizer, NN, exp/tanh, policy evaluation, value recursion, or new world.
The arithmetic here only checks the exact archived affine coefficients and
the previously specified upward F64 conversion of INNER + 2^-36.
"""
import hashlib
import json
import math
from pathlib import Path
import resource
import struct
import sys
import time
import zipfile
from fractions import Fraction as F

ROOT = Path('/tmp/wsp-20a6-runtime/qualification/wsp_transaction_integration_20261203')
OUTPUT = ROOT / 'actual_two_graphs_v1' / 'inputs'
ORIGINAL = Path('/tmp/hepta-q147-input-rebuild-after-environment-loss-20261202-v1/portable_inputs/original')
RECOVERY = Path('/tmp/wsp-20a6-neuron/recovery_v1')
MODEL_PATH = Path('/tmp/wsp-20a6-runtime/qualification/producer_semantics_20261202/original_v6_recovered/common/models/fit_11/ORIGINAL/KEEP/MODEL.json')
PROTECTED = 'b29cbe29a5783ef86bd8370ad72b3e9f295b048e2f51593ec1fa389b8ab0076d'
PARENT = 'cce6d9e9a1b9a2f17c2fbe3668fedccdaba6de3499d32bb3bd737c656efd9c1b'
PROFILE = 'original-trunk.fixed-B49.q147.v1'
OBJECTIVE = 'hepta.renewal.six-tick.stored-f64-dyadic-additive-no-renormalization.v1'
PINS = {
    'A': (RECOVERY / 'actual_v1/A.f64le', 3644424, 'd9fea7bdead8b3d1ecca2c194f1a323ba3a3b21e89e6fa7d2f7e18d7065b73e5'),
    'b': (RECOVERY / 'actual_v1/B_SOLVER.f64le', 24792, '64e2b9cb0ccabfc3a684f68a1f88f99c8bd566eb16e3f50b5ad8d4f6722f2da2'),
    'constraints': (RECOVERY / 'actual_v1/CONSTRAINTS_PRIVATE.json', 30814620, 'f8a136193d9fc2b21a016308d76e804b0ccf449c2b62f46b367a0f407bda4544'),
    'recovery_result': (RECOVERY / 'actual_v1/RESULT.json', 15092, 'f3816080e07ffba0e0a8e2883fdb8ec7ca1bffadd00bc1f94e9dfd2a697d92c3'),
    'independent_peer': (Path('/tmp/wsp-20a6-literature-recovery/neuron_recovery_peer_v1/RESULT.json'), 10159, '9f8a5fb7b1e609498e666873fb6cb1d5cb04cd8eded8ead5335d1ceb2d52eb7c'),
    'old_candidate_restored': (RECOVERY / 'restored_original/CANDIDATE_PRIVATE.MODEL.json', 384622, '0ccddbd2fdd970af92edff537dd2fa638122703f6059f85e6da8f1bab0a05b8e'),
    'integer_rn_reader': (Path('/tmp/hepta-wsp-coordinated-keep-floor-qualification-source-20261202-v1/source/q147_catalogue_reader.py'), 29941, '96e48772b6d9577f46c7b210891091a66b8556b74e93d27bb372848d34fedfae'),
}
WORLDS = [
    ('IID_000', '09_IID_000.zip', 852417, '0cb89f44ea24b30ee5ec83d1b396c3a5a70e470cdb3ffb83f9e0623aaa3c7c48', 803, 257, 255),
    ('IID_001', '10_IID_001.zip', 618751, '6266e4b5b2a3e10d3a29827c5eb71a92b70434e471c3c5bb00ef2dfedb42d7d9', 510, 166, 166),
]


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def pin(raw):
    return {'bytes': len(raw), 'sha256': sha(raw)}


def read(spec):
    path, size, digest = spec
    raw = path.read_bytes()
    need(pin(raw) == {'bytes': size, 'sha256': digest}, 'frozen input: ' + str(path))
    return raw


def save(path, raw):
    with path.open('xb') as output:
        output.write(raw)
    return pin(raw)


def frac(value):
    return F(int(value['numerator_hex'], 16), int(value['denominator_hex'], 16))


def framed(domain, parts):
    domain = domain.encode()
    out = struct.pack('<Q', len(domain)) + domain + struct.pack('<Q', len(parts))
    for part in parts:
        out += struct.pack('<Q', len(part)) + part
    return sha(out)


def bind_sources(sources):
    records = [framed('hepta.weight.conditional-q147-source.v1', [s['name'].encode(), struct.pack('<Q', s['bytes']), s['sha256'].encode()]) for s in sources]
    return framed('hepta.weight.conditional-q147-sources.v1', [struct.pack('<Q', len(records))] + [s.encode() for s in records])


def graph_wire(graph, policy):
    n = len(graph['states'])
    order = graph['order']
    need(len(policy) == n and sorted(order) == list(range(n)), 'complete policy/order')
    out = bytearray(b'HNDAG001' + struct.pack('<IIB3x', n, graph['initial'], 1))
    out.extend(struct.pack('<' + 'I' * n, *order))
    rank = {state: i for i, state in enumerate(order)}
    edges = 0
    for i, state in enumerate(graph['states']):
        mask = graph['masks'][i]
        need(len(mask) == 6 and all(type(x) is bool for x in mask) and mask[0], 'six legal action bits')
        tick = state['tick']
        need(type(tick) is int and 0 <= tick <= 6, 'six-tick admitted graph')
        need(type(policy[i]) is int and 0 <= policy[i] < 6 and mask[policy[i]], 'original legal KEEP')
        out.extend(struct.pack('<BB2x', tick, sum(int(x) << j for j, x in enumerate(mask))))
        terminal = graph['terminal'][i]
        need(len(terminal) == 6 and all(math.isfinite(x) and abs(x) <= 4 for x in terminal), 'bounded terminal words')
        out.extend(struct.pack('<6d', *terminal))
        need(len(graph['edges'][i]) == 3, 'three continuation edge lists')
        for action, transitions in enumerate(graph['edges'][i], 1):
            need(len(transitions) <= 255 and (mask[action] or not transitions), 'complete action edge list')
            out.extend(struct.pack('<B3x', len(transitions)))
            for probability, successor, fee in transitions:
                need(type(successor) is int and 0 <= successor < n and rank[successor] > rank[i], 'acyclic successor')
                need(graph['states'][successor]['tick'] > tick, 'strictly increasing tick')
                need(math.isfinite(probability) and 0 <= probability <= 1 and math.isfinite(fee) and abs(fee) <= 4, 'finite edge words')
                out.extend(struct.pack('<dId', probability, successor, fee))
                edges += 1
    out.extend(bytes(policy))
    return bytes(out), edges


def main():
    started = time.monotonic()
    OUTPUT.mkdir(parents=True, exist_ok=False)
    result = {'schema': 'hepta.wsp.composed-two-world-byte-derivation.v1', 'status': 'STARTED',
              'new_nn_calls': 0, 'new_dp_calls': 0, 'new_qr_calls': 0, 'new_worlds': 0,
              'affine_word_membership_checks': 0, 'affine_rational_word_checks': 0, 'rhs_upward_word_checks': 0}
    try:
        raw = {k: read(v) for k, v in PINS.items()}
        model_raw = MODEL_PATH.read_bytes()
        need(len(model_raw) == 384628 and sha(model_raw) == PARENT, 'complete original anchor')
        model = json.loads(model_raw)
        constraints = json.loads(raw['constraints'])
        peer = json.loads(raw['independent_peer'])
        old = json.loads(raw['recovery_result'])
        need(peer['status'] == 'PASS' and peer['original_candidate_sha256'] == sha(raw['old_candidate_restored']), 'old-byte recovery peer')
        need(sha(raw['old_candidate_restored'][:-1]) == old['candidate']['sha256'] and raw['old_candidate_restored'][-1:] == b'\n', 'unique trailing LF bridge')
        need(peer['only_wrapper_difference'] == 'one trailing LF, no parameter change', 'recovery interpretation')
        need(next(w['id'] for w in peer['worlds'] if frac(w['root_gain']) > 0) == 'IID_001', 'frozen first positive world')
        need(frac(peer['worlds'][0]['root_gain']) == 0 and peer['worlds'][0]['id'] == 'IID_000', 'frozen zero-root world')
        need(len(constraints['rows']) == 3099 and len(constraints['memberships']) == 3573, 'whole original affine catalogue')
        need(frac(constraints['margin']) == F(1, 2**30) and frac(constraints['solver_guard']) == F(1, 2**36), 'unchanged pre-existing RHS convention')
        fixed_b = model['network']['w2'][3] + [model['network']['b2'][3]]
        fixed_b_raw = struct.pack('<49d', *fixed_b)
        fixed_b_words = [format(x, '016x') for x in struct.unpack('<49Q', fixed_b_raw)]
        global_pins = {k: {'original_path': str(v[0]), **pin(raw[k])} for k, v in PINS.items()}
        global_pins['anchor'] = {'original_path': str(MODEL_PATH), **pin(model_raw)}
        save(OUTPUT / 'ORIGINAL.MODEL.json', model_raw)
        save(OUTPUT / 'q147_catalogue_reader.py', raw['integer_rn_reader'])
        save(OUTPUT / 'RECOVERY_PEER.json', raw['independent_peer'])
        result['worlds'] = []
        for world, zip_name, zip_size, zip_sha, n, membership_count, row_count in WORLDS:
            world_dir = OUTPUT / world
            world_dir.mkdir()
            zip_raw = read((ORIGINAL / zip_name, zip_size, zip_sha))
            with zipfile.ZipFile(ORIGINAL / zip_name) as archive:
                names = archive.namelist()
                need(len(names) == len(set(names)), 'unique archive member names')
                members = {name: archive.read(name) for name in names}
            pins = json.loads(members['MEMBER_SHA256.json'])
            for name, spec in pins.items():
                need(pin(members[name]) == {'bytes': spec['bytes'], 'sha256': spec['sha256']}, 'complete archived member: ' + name)
            graph = json.loads(members['GRAPH.json'])
            bindings = json.loads(members['BINDINGS.json'])
            need(len(graph['states']) == n and graph['initial'] == 0 and len(graph['keys']) == n, 'frozen graph extent')
            policy = list(struct.unpack('<' + 'q' * n, members['ORIGINAL_KEEP_actions.i64le']))
            wire, edges = graph_wire(graph, policy)
            if world == 'IID_000':
                need(sha(wire) == '107d4bb31420d757c37bf62a70c540acf436e6edd8525fe235d9657ec6ac2e27', 'independent old803 full-wire pin')
            x = members['X.f64le']
            hidden = members['ORIGINAL_H.f64le']
            need(len(x) == n * 85 * 8 and len(hidden) == n * 49 * 8, 'original source49 and X85 extents')
            need(bindings['arrays']['ORIGINAL_H.f64le']['sha256'] == sha(hidden), 'original H representation')
            ids = [sha(key.encode()) for key in graph['keys']]
            need(len(set(ids)) == n, 'complete key identities')
            state_sha = framed('hepta.weight.state-sequence.v1', [key.encode() for key in ids])
            selected = [dict(item) for item in constraints['memberships'] if item['world'] == world]
            rows = sorted({item['row'] for item in selected})
            need(len(selected) == membership_count and len(rows) == row_count <= 2048, 'whole per-world summary, no truncation')
            hrows = list(struct.iter_unpack('<49d', hidden))
            for item in selected:
                i, witness, unsafe, row = item['state'], item['witness'], item['unsafe'], item['row']
                need(0 <= i < n and witness != unsafe and graph['masks'][i][witness] and graph['masks'][i][unsafe], 'bound comparison membership')
                expected = [F(0)] * 147
                for action, sign in [(witness, 1), (unsafe, -1)]:
                    if action in (1, 2, 3):
                        for j, value in enumerate(hrows[i]):
                            expected[(action - 1) * 49 + j] += sign * F.from_float(value)
                stored = struct.unpack_from('<147d', raw['A'], row * 147 * 8)
                need(all(F.from_float(a) == b for a, b in zip(stored, expected)), 'source49 row coefficient derivation')
                result['affine_word_membership_checks'] += 147
            problem = bytearray(b'HNPLAN01' + struct.pack('<II', 147, row_count))
            for row in rows:
                a = raw['A'][row * 147 * 8:(row + 1) * 147 * 8]
                b = raw['b'][row * 8:(row + 1) * 8]
                need(all(F.from_float(x) == frac(y) for x, y in zip(struct.unpack('<147d', a), constraints['rows'][row]['a'])), 'exact original A words')
                result['affine_rational_word_checks'] += 147
                target = frac(constraints['rows'][row]['inner']) + frac(constraints['solver_guard'])
                up = float(target)
                if F.from_float(up) < target:
                    up = math.nextafter(up, math.inf)
                need(struct.pack('<d', up) == b, 'existing upward INNER+guard word')
                result['rhs_upward_word_checks'] += 1
                problem.extend(b + a)
            problem = bytes(problem)
            selection = encode({'world': world, 'full_constraints': pin(raw['constraints']), 'row_indices': rows, 'memberships': selected,
                                'left_coefficients_checked_against_original_H49': True, 'right_hand_side_source': 'existing INNER+2^-36 upward F64 words',
                                'safe_witness_or_physical_law_rederived_here': False})
            records = [('compiled_graph_wire', wire), ('feature_x85', x), ('original_h49', hidden), ('original_graph_json', members['GRAPH.json']),
                       ('original_world_zip', zip_raw), ('selected_memberships', selection), ('full_affine_a', raw['A']), ('full_solver_rhs', raw['b']),
                       ('full_constraints', raw['constraints']), ('recovered_old_policy_peer', raw['independent_peer'])]
            sources = [{'name': name, **pin(value)} for name, value in records]
            problem_sha = sha(problem)
            summary_sha = framed('hepta.weight.conditional-q147-summary.v1', [s.encode() for s in [PROFILE, PARENT, PROTECTED, problem_sha, sha(fixed_b_raw), bind_sources(sources)]] + [struct.pack('<Q', row_count), struct.pack('<Q', 147)])
            gate = {'graph_wire_hex': wire.hex(), 'graph_sha256': sha(wire), 'feature_f64_le_hex': x.hex(), 'feature_sha256': sha(x),
                    'state_ids': ids, 'state_order_sha256': state_sha, 'minimum_gain_word': '0000000000000000', 'require_all_states_nondecreasing': True}
            gate['feature_binding_sha256'] = framed('hepta.weight.native-full-hidden-x85.v1', [s.encode() for s in ['hepta.renewal.bound-supplied-x85.native-hidden.v1', PARENT, PARENT, PROTECTED, sha(wire), state_sha, sha(x)]] + [struct.pack('<Q', n)])
            request = {'operation': 'plan_transact_neuron_charge244_q147', 'anchor': {'sha256': PARENT, 'bytes_hex': model_raw.hex()},
                       'objective_profile': OBJECTIVE, 'planning_profile': PROFILE,
                       'summary': {'fixed_b_words': fixed_b_words, 'problem_wire_hex': problem.hex(), 'problem_sha256': problem_sha, 'sources': sources, 'summary_binding_sha256': summary_sha}, 'gate': gate}
            files = {}
            for name, data in [('REQUEST.private.json', encode(request)), ('GRAPH.hndag', wire), ('PROBLEM.hnplan', problem), ('SELECTED_ROWS.private.json', selection)]:
                files[name] = save(world_dir / name, data)
            for name in ['GRAPH.json', 'X.f64le', 'ORIGINAL_H.f64le', 'ORIGINAL_KEEP_actions.i64le', 'ORIGINAL_KEEP_logits.f64le', 'ORIGINAL_KEEP_scores.f64le', 'MEMBER_SHA256.json', 'BINDINGS.json']:
                files[name] = save(world_dir / name, members[name])
            result['worlds'].append({'id': world, 'states': n, 'edges': edges, 'unique_rows': row_count, 'memberships': membership_count,
                                    'original_zip': {'name': zip_name, **pin(zip_raw)}, 'files': files,
                                    'old_same_parameter_recovery_root_gain': next(w['root_gain'] for w in peer['worlds'] if w['id'] == world),
                                    'new_qr_candidate_gain_guaranteed': False})
        result.update({'status': 'PASS_BYTE_DERIVATION_ONLY', 'global_inputs': global_pins,
                       'source': pin(Path(__file__).read_bytes()), 'no_zero_charge_inputs_used': True,
                       'selection_scope': 'IID_000 plus first positive world in archived order from the independently verified same-parameter recovery evaluation; not an original lost RESULT receipt, not fresh generalization',
                       'native_protected_identity_source': 'previously qualified complete cce6 original native inspection; recomputed by the new operation at admission',
                       'source_law_or_safe_witness_semantics_reproved': False})
    except Exception as error:
        result.update(status='FAILED_BYTE_DERIVATION', error=repr(error))
        raise
    finally:
        usage = resource.getrusage(resource.RUSAGE_SELF)
        result['complete_process_cpu_seconds'] = usage.ru_utime + usage.ru_stime
        result['main_wall_seconds'] = time.monotonic() - started
        result['measurement_scope'] = 'whole process CPU including imports; wall begins at main entry; final receipt serialization excluded'
        save(OUTPUT / 'DERIVATION_RESULT.json', encode(result))
        print(json.dumps({'status': result['status'], 'complete_process_cpu_seconds': result['complete_process_cpu_seconds'], 'main_wall_seconds': result['main_wall_seconds'], 'worlds': [{k:v for k,v in w.items() if k not in ['files']} for w in result.get('worlds', [])]}, sort_keys=True))


if __name__ == '__main__':
    main()
