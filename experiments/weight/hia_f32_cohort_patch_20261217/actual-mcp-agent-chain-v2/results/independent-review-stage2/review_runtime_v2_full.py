"""Independent, stdlib-only checks of saved v2 traces and restoration bytes.

This program never imports the provider, Actor, compiler, solver or HIA library.
It checks recorded transitions by direct substitution. It does not draw latent
tapes, evaluate a new policy, run a Bellman recurrence or modify an input file.
"""
from pathlib import Path
from fractions import Fraction as F
from collections import Counter
import argparse
import copy
import hashlib
import json
import math
import struct
import time


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value, newline=True):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)
            + ('\n' if newline else '')).encode()


def need(value, reason):
    if not value:
        raise AssertionError(reason)


def pack(value):
    return {'exact': str(value), 'approximate': float(value)}


def decode(raw):
    length = int.from_bytes(raw[:8], 'little')
    head = json.loads(raw[8:8+length])
    arrays, offsets = {}, {}
    spans = []
    for name, row in head.items():
        need(row['dtype'] == 'F32', 'all tensors F32')
        low, high = row['data_offsets']
        count = math.prod(row['shape'])
        need(high-low == 4*count, 'shape storage extent')
        arrays[name] = struct.unpack('<'+'f'*count, raw[8+length+low:8+length+high])
        need(all(map(math.isfinite, arrays[name])), 'all stored words finite')
        offsets[name] = 8+length+low
        spans.append((low, high))
    spans.sort()
    need(spans[0][0] == 0 and spans[-1][1]+8+length == len(raw), 'complete storage')
    need(all(a[1] == b[0] for a, b in zip(spans, spans[1:])), 'contiguous tensors')
    need(sum(map(len, arrays.values())) == 4324, '4324 complete words')
    need(set(arrays) == {'network.w1','network.b1','network.w2','network.b2'}, 'four tensors')
    return arrays, offsets


def check_saved_step(public, before, row, tape):
    """Algebraic consistency of one saved edge, not execution of a policy."""
    need(before == row['state'] and not before['terminal'], 'causal state continuity')
    tick = before['tick']
    prior = tick < 6
    can_read = (prior and before['budget'] > 0 and not before['broken']
                and before['pending'] is None and tick+public['read_delay'][tick] <= 6)
    legal = [True, prior, can_read, prior and before['broken'], True, True]
    need(legal == row['legal'], 'original legal mask')
    q, action = row['q'], row['action']
    need(len(q) == 6 and all(map(math.isfinite, q)), 'six finite saved scores')
    need(action == min((a for a in range(6) if legal[a]), key=lambda a: (-q[a], a)),
         'first legal argmax')
    need(q[0] == 0 and q[4] == 1-2*row['belief'] and q[5] == 2*row['belief']-1,
         'original STOP and dual terminal channel scores')
    need(math.isfinite(row['logit']) and 0 <= row['belief'] <= 1, 'saved belief domain')
    pending = before['pending']
    if action == 2:
        pending = {'source_tick':tick, 'due_tick':tick+public['read_delay'][tick]}
    due = (pending['due_tick'] if action not in (0,4,5) and pending
           and pending['due_tick'] == tick+1 else None)
    need(due == row['due'], 'due boundary')
    completion = None
    if due is not None:
        completion = ({'failure':True,'observation_tick':due} if tape['failures'][due-1]
                      else {'observation':tape['observations'][due-1], 'observation_tick':due})
    need(completion == row['completion'], 'recorded common-tape completion')
    after = copy.deepcopy(before)
    if action in (0,4,5):
        after.update(terminal=True, submitted=None if action == 0 else action-4, pending=None)
        return after
    if action == 2:
        after['budget'] -= 1
        after['charges'] += public['read_price'][tick]
        after['pending'] = {'source_tick':tick, 'due_tick':tick+public['read_delay'][tick]}
    elif action == 3:
        after['broken'] = False
        after['charges'] += public['repair_price']
    after['tick'] += 1
    after['elapsed'] += public['duration'][tick]
    after['charges'] += public['latency_price']*public['duration'][tick]
    if due is not None:
        request = after['pending']
        after['pending'] = None
        if completion.get('failure',False):
            after['broken'] = True
        else:
            y, reliability = completion['observation'], public['reliability'][due-1]
            after['history'].append({'source_tick':request['source_tick'], 'observation_tick':due,
                                     'observation':y, 'reliability':reliability})
            after.update(last_symbol=2*y-1, last_reliability=reliability)
    return after


def main(root, out):
    start = time.monotonic()
    ledger = {}
    def raw(relative):
        path = root/relative
        need(not path.is_symlink() and path.is_file(), 'regular local evidence')
        b = path.read_bytes()
        ledger[relative] = {'path':relative,'bytes':len(b),'sha256':sha(b)}
        return b
    def read(relative):
        return json.loads(raw(relative))
    manifest = read('FILES_MANIFEST.json')
    for row in manifest['files']:
        path = Path(row['path'])
        need(not path.is_absolute() and '..' not in path.parts, 'bounded archive path')
        b = raw(row['path'])
        need((len(b),sha(b)) == (row['bytes'],row['sha256']), 'archive file identity '+str(path))
    need(len(manifest['files']) == 192 and len(ledger) == 193, 'entire archive extent')
    need(sum(x['bytes'] for x in manifest['files']) == manifest['total_payload_bytes'], 'payload total')
    prefix = 'attempt-v2/output/'
    protocol_bytes = raw('attempt-v2/PROTOCOL_FROZEN.json')
    need(sha(protocol_bytes) == 'a204f16a0835b31fb67f28c59910e65a9afb594beda2b3c823f0836dec3a8c18', 'frozen v2 protocol')
    protocol = json.loads(protocol_bytes)
    public = read('original-provider/inputs/public-world.json')
    physics = read('original-provider/inputs/PHYSICAL_TEMPLATE.private.json')
    parent = raw('original-provider/inputs/parent_f32.safetensors')
    candidate = raw(prefix+'CANDIDATE_FROZEN.safetensors')
    parent_sha, candidate_sha = sha(parent), sha(candidate)
    need(parent_sha == protocol['baseline_sha256'], 'parent full file')
    parent_arrays, offsets = decode(parent)
    candidate_arrays, _ = decode(candidate)
    rows = read(prefix+'campaign/slots/0001/rows.json')
    traces = read(prefix+'EPISODE_TRACES.private.json')
    result = read(prefix+'RESULT.json')
    need(len(rows) == len(traces) == 128, 'all paired episodes')
    need([r['seed'] for r in rows] == [r['seed'] for r in traces] == list(range(128)), 'fixed seed order')
    trace_cost = Counter()
    group_stats = {}
    gains, reward_deltas, cost_deltas, rounding_residuals = [], [], [], []
    histogram = Counter()
    for pair,row in zip(traces,rows):
        seed,tape = pair['seed'],pair['tape']
        law = 'independent' if seed%2 == 0 else 'learned'
        need(tape['law'] == law, 'actual recorded law parity')
        n = physics['n_grid']
        need(n == 31 and len(tape['latent']) == 7 and len(tape['observations']) == len(tape['failures']) == 6, 'tape extents')
        need(all(type(j) is int and 0 <= j < n+2 for j in tape['latent']), 'latent indices')
        last = tape['latent'][6]
        independent_positive = last > (n-1)//2 if last < n else last == n+1
        positive = physics['coordinates'][last] > 0 if law == 'learned' else independent_positive
        need(tape['deadline_label'] == int(positive), 'fixed true deadline-six sign')
        stats = group_stats.setdefault(law, {'pairs':0,'actions':{'baseline':Counter(),'candidate':Counter()},
            'correct':{'baseline':0,'candidate':0},'reads_requested':{'baseline':0,'candidate':0},
            'reads_completed':{'baseline':0,'candidate':0},'means':{'baseline':F(0),'candidate':F(0)},
            'positive_pairs':0,'negative_pairs':0,'quantized_sum':0})
        stats['pairs'] += 1
        metrics = {}
        for name,expected_sha in (('baseline',parent_sha),('candidate',candidate_sha)):
            episode = pair[name]
            need(episode['snapshot_sha256'] == expected_sha, 'trace full checkpoint identity')
            before = {'tick':0,'budget':3,'pending':None,'broken':False,'last_symbol':0,
                'last_reliability':.5,'history':[],'elapsed':0.,'charges':0.,'terminal':False,'submitted':None}
            need(1 <= len(episode['steps']) <= 7, 'finite episode')
            for step in episode['steps']:
                before = check_saved_step(public,before,step,tape)
                stats['actions'][name][step['action']] += 1
                trace_cost['saved_edge_substitutions'] += 1
                trace_cost['saved_legal_argmax_checks'] += 1
            need(before == episode['terminal'] and before['terminal'], 'actual complete terminal')
            reward = 0 if before['submitted'] is None else (1 if before['submitted'] == tape['deadline_label'] else -1)
            utility = reward-before['charges']
            m = {'reward':reward,'utility':utility,'charges':before['charges'],
                 'correct':float(before['submitted'] == tape['deadline_label']),
                 'submitted':before['submitted'] is not None,'reads_requested':3-before['budget'],
                 'reads_completed':len(before['history']),'elapsed':before['elapsed']}
            need(m == episode['terminal_metrics'], 'reward/fee/label original metrics')
            need(F(utility) == F(episode['utility_exact_from_binary64']) == F(row[name+'_utility']), 'exact binary64 utility binding')
            need(-2 <= F(utility) <= 1, 'predeclared bounds without clipping')
            metrics[name] = m
            for k in ('correct','reads_requested','reads_completed'):
                stats[k][name] += int(m[k])
            stats['means'][name] += F(utility)
            trace_cost['terminal_utility_checks'] += 1
        gain = F(row['candidate_utility'])-F(row['baseline_utility'])
        rd = F(metrics['candidate']['reward']-metrics['baseline']['reward'])
        cd = F(metrics['candidate']['charges'])-F(metrics['baseline']['charges'])
        q = (gain*1000).numerator//(gain*1000).denominator
        need(q == row['quantized_gain'], 'floor quantization')
        gains.append(gain);reward_deltas.append(rd);cost_deltas.append(cd)
        rounding_residuals.append(gain-(rd-cd));histogram[q] += 1
        stats['positive_pairs'] += gain > 0
        stats['negative_pairs'] += gain < 0
        stats['quantized_sum'] += q
    for stats in group_stats.values():
        stats['means'] = {k:pack(v/stats['pairs']) for k,v in stats['means'].items()}
        stats['gain_mean'] = pack(F(stats['means']['candidate']['exact'])-F(stats['means']['baseline']['exact']))
        stats['actions'] = {k:dict(v) for k,v in stats['actions'].items()}
    need(trace_cost['saved_legal_argmax_checks'] == 1792, 'complete forward count')
    counters = read(prefix+'PROVIDER_COUNTERS.json')
    need(counters == {'checkpoint_parses':257,'episodes':256,'forwards':1792,'latent_tapes':128,'pairs':128,'random_entropy_calls':0}, 'original execution counters')
    gain = sum(gains,F(0))/128
    need(str(gain) == result['paired_observed_mean_gain'], 'result observed mean')
    owner = read(prefix+'OWNER_CALLS.private.json')
    need([x['request']['op'] for x in owner] == ['patch','subject','subject','restore','subject'], 'five original owner calls')
    replies = []
    for call in owner:
        need(sha(canonical(call['request'])) == call['request_sha256'], 'owner request binding')
        for stream in ('stdout','stderr'):
            b = call[stream].encode()
            need((len(b),sha(b)) == (call[stream+'_bytes'],call[stream+'_sha256']), 'complete owner stream')
        need(call['returncode'] == 0 and call['outcome'] == 'complete-success-response', 'owner terminal success')
        reply = json.loads(call['stdout'])
        need(reply['ok'], 'owner success reply')
        replies.append(reply['result'])
    patch,restored = replies[0],replies[3]
    need(patch == read(prefix+'PATCH_RECEIPT.json'), 'saved patch receipt binding')
    need(patch['source_sha256'] == restored['sha256'] == parent_sha and patch['sha256'] == restored['source_sha256'] == candidate_sha, 'patch and inverse identity')
    need(patch['hia_patch']['identity'] == restored['hia_patch']['identity'], 'same retained HIA kernel/profile identity')
    need(patch['hia_patch']['snapshot_sha256'] == restored['hia_patch']['output_sha256']
         and patch['hia_patch']['output_sha256'] == restored['hia_patch']['snapshot_sha256'], 'HIA packed snapshots inverted')
    for reply in (patch,restored):
        need(reply['all_members_verified'] and reply['hia_patch']['ffi_return_word'] == 0, 'qualified owner recorded success')
        need(not reply['source_modified'] and not reply['incumbent_pointer_modified'] and not reply['production_eligible'], 'research artifacts only')
    artifacts = {}
    for reply,source,target in ((patch,parent,candidate),(restored,candidate,parent)):
        base = prefix+'owner-state/weight-artifacts-v1/'+reply['artifact_id']+'/'
        stored = raw(base+'model.safetensors')
        need(stored == target, 'full 17592-byte artifact equality')
        man = read(base+'manifest.json')
        need(man['target_sha256'] == sha(target) and man['source_size_bytes'] == len(source), 'manifest full file identity')
        rebuilt = bytearray(source)
        seen = set()
        for member in man['patches']:
            for change in member['changes']:
                pos = change['file_offset']
                need(pos == offsets[member['tensor_name']]+4*change['index'] and pos not in seen, 'exact tensor offsets')
                seen.add(pos)
                need(source[pos:pos+4].hex() == change['expected_hex'], 'expected original word')
                rebuilt[pos:pos+4] = bytes.fromhex(change['replacement_hex'])
        need(bytes(rebuilt) == target and len(seen) == 98, 'independent manifest byte patch')
        need(man['changed_bytes'] == sum(a!=b for a,b in zip(source,target)) == 327, 'changed byte count')
        artifacts[reply['artifact_id']] = {'sha256':sha(stored),'bytes':len(stored),'changed_words':len(seen)}
    need(replies[1] == replies[2] and replies[1]['target_sha256'] == candidate_sha, 'same candidate subject readbacks')
    need(replies[4]['target_sha256'] == parent_sha and replies[4]['restoration_of'] == patch['artifact_id'], 'restored subject identity')
    need(raw(prefix+'campaign/slots/0001/candidate.bin') == candidate, 'campaign candidate bytes')
    request = owner[0]['request']['params']
    need(owner[0]['request'] == read(prefix+'PATCH_REQUEST.json'), 'patch request saved identity')
    need(request['expected_sha256'] == parent_sha, 'patch parent pin')
    squared = sum(((F(x)-F(y))**2 for name in parent_arrays for x,y in zip(candidate_arrays[name],parent_arrays[name])),F(0))
    for reply in (patch,restored):
        budget = reply['global_budget']
        need(F(int(budget['squared_update_units_hex'],16))*F(2)**budget['squared_update_unit_exponent'] == squared, 'exact native budget integer')
        need(squared <= F(1,16) and budget['within_budget'], 'full exact radius')
    calls = read(prefix+'MCP_CALLS.private.json')
    sessions = read(prefix+'MCP_SESSIONS.json')
    need(len(calls) == 6 and len(sessions) == 2, 'native call and session counts')
    for call in calls:
        wire = call['request_wire'].encode()
        need(sha(wire) == call['request_wire_sha256'], 'exact MCP wire hash')
        parsed = json.loads(wire)
        need(parsed['id'] == call['sequence'] and parsed['method'] == 'tools/call'
             and parsed['params'] == {'name':call['tool'],'arguments':call['arguments']}, 'exact MCP wire argument/ID binding')
        need(sha(canonical(call['result'])) == call['result_sha256'], 'MCP full saved result hash')
        need(call['binary_sha256'] == protocol['mcp_binary']['sha256'] and call['matching_response_id_verified_by_original_client'], 'pinned owned MCP call')
        session = sessions[call['session']-1]
        need(call['owned_child_pid'] == session['owned_child_pid'], 'owned child consistency')
    need([bool(c['result'].get('isError')) for c in calls] == [False,False,True,False,True,False], 'fixed two negative calls')
    for session in sessions:
        need(session['closed'] and session['owned_reader_joined'] and session['numeric_process_threads_after_close'] == 1
             and session['binary_identity_rechecked_after_close'], 'saved lifecycle admission')
    read_result = json.loads(calls[1]['result']['content'][0]['text'])
    need(bytes.fromhex(read_result['result']['bytes_hex']) == parent, 'MCP read complete checkpoint bytes')
    native_request = read(prefix+'NATIVE_RIDGE_REQUEST.private.json')
    native_plan = read(prefix+'NATIVE_RIDGE_PLAN.private.json')
    need(calls[-1]['arguments'] == native_request and json.loads(calls[-1]['result']['content'][0]['text']) == native_plan, 'whole native planning request/response')
    binding = read(prefix+'PLANNING_BINDING.json')['exact_head_binding']
    need(sha(canonical(calls[-1])) == binding['owned_stdio_call_sha256'], 'whole call binding hash')
    need(sha(canonical(native_request)) == binding['planner_input_sha256'] and sha(canonical(native_plan)) == binding['planner_response_sha256'], 'objective bindings')
    for j in range(4):
        before = list(parent_arrays['network.w2'][48*j:48*(j+1)])+[parent_arrays['network.b2'][j]]
        after = list(candidate_arrays['network.w2'][48*j:48*(j+1)])+[candidate_arrays['network.b2'][j]]
        need(native_request['base_weights'][j] == before and native_plan['weights_f32'][j] == after, 'native head exactly lowered')
    need(all(row[3] == 0 for row in native_request['sample_weights']), 'belief untrained sample axis')
    need(native_request['base_weights'][3] == native_plan['weights_f32'][3], '49 belief words preserved')
    handoff = read(prefix+'CAMPAIGN_HANDOFF_RESULT.json')
    need(handoff['restoration']['sha256'] == parent_sha and handoff['restoration']['full_readback_verified'], 'automatic restoration handoff')
    need(not handoff['native_gate_passed'] and not handoff['statistical_admission_passed'] and not handoff['production_eligible'], 'rejection not admission')
    need(handoff['evaluation_mode'] == 'fit53_public_fixed_seed_software_qualification', 'exposed qualification scope')
    gates = read(prefix+'NATIVE_GATE_CALLS.json')
    need(gates == [{'arguments':[128,78960,40320,0,3000,5],'result':0}], 'one unchanged gate')
    receipt = read(prefix+'campaign/slots/0001/receipt.json')
    receipt_without_hash = {k:v for k,v in receipt.items() if k != 'receipt_sha256'}
    need(sha(canonical(receipt_without_hash,False)) == receipt['receipt_sha256'] == handoff['campaign_receipt_sha256'], 'original campaign canonical receipt')
    prior = read('attempt-v1/output/RESULT.json')
    need(not prior['passed'] and 'NUMERIC_PROCESS_NOT_SINGLE_THREADED' in json.dumps(prior), 'prior failed attempt retained')
    prior_counters = read('attempt-v1/output/PROVIDER_COUNTERS.json')
    need(all(v == 0 for v in prior_counters.values()), 'prior failed before provider episodes')
    output = {'schema':'independent-saved-runtime-v2-full-review-v1','status':'PASS_SAVED_EVIDENCE',
        'protocol_sha256':sha(protocol_bytes),'archive_payload_files':192,'archive_manifest_included_files':193,
        'archive_payload_bytes':manifest['total_payload_bytes'],'trace_checks':dict(trace_cost),
        'recorded_law_and_deadline_label_checks':128,'recorded_tape_probability_or_entropy_reexecution':False,
        'by_law':group_stats,'quantized_gain_histogram':dict(histogram),
        'observed_mean_gain':pack(gain),'reward_gain_mean':pack(sum(reward_deltas,F(0))/128),
        'charge_increase_mean':pack(sum(cost_deltas,F(0))/128),
        'mean_binary64_subtraction_residual':pack(sum(rounding_residuals,F(0))/128),
        'complete_parent_sha256':parent_sha,'complete_candidate_sha256':candidate_sha,
        'complete_restored_parent_byte_identity':True,'owner_calls_checked':5,'artifacts':artifacts,
        'full_update_squared_norm':pack(squared),'same_saved_HIA_apply_restore_identity':True,
        'native_MCP_call_bindings_checked':6,'closed_sessions_checked':2,
        'native_Belief_49_words_unchanged':True,'new_model_forwards':0,'new_policy_DP':0,'new_solver_calls':0,
        'new_HIA_calls':0,'new_MCP_calls':0,'new_worlds_or_entropy':0,'new_alpha':0,
        'native_gate_rejected':True,'software_qualification_passed':True,'statistical_admission':False,
        'production_eligible':False,'prior_numeric_failure_retained':True,
        'limits':['Saved q values are checked for legality and argmax; no fresh Actor calculation authenticates them.',
                  'Recorded latent tapes are checked for law parity, true deadline sign and causal completions, not regenerated.',
                  'Original receipts and complete files bind research artifacts; no external signature, adversarial same-UID authentication or live incumbent change is claimed.',
                  'Full restoration means an inverse research artifact equals the parent byte for byte; the original source and incumbent pointer were never modified.',
                  'Native semantic rows cover the fixed renewal endpoint law; no general First-Passage/Reset or recursive NDU implementation is certified.',
                  'Recorded fixed seeds are exposed software qualification data, not independent prospective model-quality evidence.'],
        'wall_seconds':time.monotonic()-start}
    out.mkdir(exist_ok=False)
    (out/'REVIEW.json').write_bytes(canonical(output))
    (out/'READ_LEDGER.json').write_bytes(canonical({'scope':'All manifest payloads hashed; parsed audit inputs identified by source.',
        'files':list(ledger.values()),'audit_source_sha256':sha(Path(__file__).read_bytes()),'original_code_imported':False}))
    print(json.dumps({'status':output['status'],'checks':dict(trace_cost),'mean_gain':str(gain),
                      'owner_calls':5,'MCP_calls_checked':6,'wall_seconds':output['wall_seconds']},sort_keys=True))


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--root',type=Path,default=Path('/tmp/wsp2a7-mcp-agent-full-evidence'))
    ap.add_argument('--output',type=Path,default=Path('/tmp/hepta-literature-postcutoff-20261217/runtime_v2_full_review'))
    args = ap.parse_args()
    main(args.root,args.output)
