"""Predeclared complete-F32 program probes for real provider branch coverage.

These five constructed policies are software probes, not trained-model quality
candidates. They execute the same unmodified original Actor and provider.episode.
"""
from pathlib import Path
from fractions import Fraction as F
import argparse
import collections
import datetime
import hashlib
import json
import os
import struct
import sys
import time
import traceback


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, value):
    raw = value if isinstance(value, bytes) else canonical(value)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())


def verify_original(root, protocol):
    raw = (root/'PROTOCOL_FROZEN.json').read_bytes()
    if sha(raw) != protocol['original_provider_protocol_sha256']:
        raise ValueError('ORIGINAL_PROVIDER_PROTOCOL')
    original = json.loads(raw)
    for name, pin in original['files'].items():
        b = (root/name).read_bytes()
        if len(b) != pin['bytes'] or sha(b) != pin['sha256']:
            raise ValueError('ORIGINAL_PROVIDER_SOURCE_OR_INPUT_CHANGED:' + name)


def snapshot(parent, bias):
    length, = struct.unpack('<Q', parent[:8])
    raw = parent[:8 + length] + bytes(4324 * 4)
    if len(raw) != len(parent):
        raise ValueError('COMPLETE_PROBE_EXTENT')
    return raw[:-16] + struct.pack('<4f', *bias)


def run(root, protocol):
    original = Path(protocol['original_provider_root'])
    verify_original(original, protocol)
    sys.path.insert(0, str(original/'source'))
    from weight_runtime import fit53_complete_episode as provider
    provider.initialize()
    if any(provider.COUNTERS.values()):
        raise ValueError('NO_MODEL_CALLS_BEFORE_PROBE_CLAIM')
    ctx, Actor, public, template, laws, confusion = provider.initialize()
    parent = (original/'inputs/parent_f32.safetensors').read_bytes()
    output = root/'output'
    output.mkdir(mode=0o700)
    tapes = {seed: provider.latent_tape(seed) for seed in protocol['seeds']}
    originals = json.loads((original/'output/EPISODE_TRACES.private.json').read_bytes())
    if sha((original/'output/EPISODE_TRACES.private.json').read_bytes()) != protocol['original_trace_sha256']:
        raise ValueError('RETAINED_PUBLIC_TAPE_SOURCE')
    if any(tapes[seed] != originals[seed]['tape'] for seed in protocol['seeds']):
        raise ValueError('PUBLIC_TAPES_NOT_IDENTICAL_TO_RETAINED_RUN')
    counter = collections.Counter()
    traces = []
    for program in protocol['programs']:
        raw = snapshot(parent, program['b2'])
        if sha(raw) != program['snapshot_sha256']:
            raise ValueError('PREDECLARED_PROBE_SNAPSHOT')
        write(output/(program['name']+'.safetensors'), raw)
        for seed in protocol['seeds']:
            tape = tapes[seed]
            before = canonical(tape)
            utility, trace = provider.episode(raw, tape)
            if before != canonical(tape):
                raise ValueError('PAIRED_TAPE_MUTATED')
            steps, terminal = trace['steps'], trace['terminal']
            expected_length = 7 if program['name'].startswith('sense_repair') else 1
            if len(steps) != expected_length:
                raise ValueError('COMPLETE_PROGRAM_LENGTH')
            expected_submit = program['submit']
            if terminal['submitted'] != expected_submit:
                raise ValueError('DIRECT_WEIGHT_PROGRAM_TERMINAL')
            exact_cost = F()
            for index, step in enumerate(steps):
                state, action, due = step['state'], step['action'], step['due']
                after = steps[index+1]['state'] if index+1 < len(steps) else terminal
                tick = state['tick']
                counter['action_'+str(action)] += 1
                if action in (0,4,5):
                    if due is not None or step['completion'] is not None or after['tick'] != tick:
                        raise ValueError('TERMINAL_NO_FUTURE_INFORMATION')
                    continue
                if after['tick'] != tick+1:
                    raise ValueError('ORIGINAL_TIME_PROGRESS')
                exact_cost += F(public['latency_price']) * F(public['duration'][tick])
                if action == 2:
                    exact_cost += F(public['read_price'][tick])
                    if state['pending'] is not None or state['broken'] or state['budget'] <= 0:
                        raise ValueError('READ_PRECONDITIONS')
                    if public['read_delay'][tick] == 2:
                        if due is not None or after['pending']['due_tick'] != tick+2:
                            raise ValueError('DELAYED_READ_MUST_NOT_COMPLETE_EARLY')
                        counter['delayed_read_request'] += 1
                    else:
                        counter['one_tick_read_request'] += 1
                if action == 3:
                    exact_cost += F(public['repair_price'])
                    if not state['broken'] or after['broken']:
                        raise ValueError('REPAIR_TRANSITION')
                    counter['repair_verified'] += 1
                if due is not None:
                    if due != tick+1 or step['completion']['observation_tick'] != due:
                        raise ValueError('CURRENT_AT_DUE_CLOCK')
                    if tape['failures'][due-1]:
                        if (step['completion'] != {'failure': True, 'observation_tick': due}
                                or not after['broken'] or len(after['history']) != len(state['history'])):
                            raise ValueError('FAILURE_HAS_NO_OBSERVATION')
                        counter['failure_verified'] += 1
                    else:
                        record = after['history'][-1]
                        if (step['completion'] != {'observation': tape['observations'][due-1], 'observation_tick': due}
                                or record['observation_tick'] != due
                                or record['observation'] != tape['observations'][due-1]
                                or record['reliability'] != public['reliability'][due-1]):
                            raise ValueError('COMPLETION_MUST_USE_DUE_STATE_OBSERVATION')
                        counter['completion_verified'] += 1
                elif step['completion'] is not None:
                    raise ValueError('NO_UNREQUESTED_OBSERVATION')
            if abs(F(terminal['charges']) - exact_cost) > F(32,1<<52):
                raise ValueError('EXACT_SYMBOLIC_COST_ENVELOPE')
            expected_reward = 0 if expected_submit is None else (1 if expected_submit == tape['deadline_label'] else -1)
            if trace['terminal_metrics']['reward'] != expected_reward:
                raise ValueError('TRUE_DEADLINE_LABEL_REWARD')
            if F(utility) != F(float(expected_reward-terminal['charges'])):
                raise ValueError('ORIGINAL_COMPLETE_EPISODE_UTILITY')
            if not program['name'].startswith('sense_repair') and expected_submit is not None:
                initial_label = int(laws[tape['law']].positive[tape['latent'][0]])
                if initial_label != tape['deadline_label']:
                    counter['early_submit_uses_later_changed_label'] += 1
            traces.append({'program':program['name'],'seed':seed,'tape':tape,'trace':trace})
    for key in ('delayed_read_request','one_tick_read_request','repair_verified',
                'failure_verified','completion_verified','early_submit_uses_later_changed_label'):
        if counter[key] == 0:
            raise ValueError('REQUIRED_BRANCH_NOT_OBSERVED:'+key)
    if (provider.COUNTERS != {'episodes':80,'forwards':272,'checkpoint_parses':80,
            'pairs':0,'latent_tapes':16,'random_entropy_calls':0}):
        raise ValueError('FIXED_BRANCH_PROBE_BUDGET')
    verify_original(original,protocol)
    provider.verify_numeric()
    write(output/'TRACES.private.json',traces)
    return {'schema':'hepta.fit53.original-provider-branch-coverage.v1','passed':True,
        'original_provider_protocol_sha256':protocol['original_provider_protocol_sha256'],
        'original_provider_and_Actor_sources_unchanged':True,'probe_models':5,
        'actual_complete_F32_tensors_per_episode':4,'actual_model_words_per_episode':4324,
        'provider_counters':provider.COUNTERS,'observed_invariants':dict(counter),
        'tapes_identical_to_previously_exposed_run':True,'new_scientific_entropy':0,
        'native_owner_calls':0,'new_Campaign_slots':0,'new_alpha_ledgers':0,
        'model_quality_comparison':False,'production_changed':False,
        'scope':'Five constructed constant-head F32 policies exercise the unchanged original Actor and actual provider.episode branches on sixteen previously exposed tapes; deterministic software coverage only',
        'trace_sha256':sha((output/'TRACES.private.json').read_bytes())}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--root',required=True)
    parser.add_argument('--protocol-sha256',required=True)
    args=parser.parse_args()
    os.umask(0o077);sys.dont_write_bytecode=True
    os.sched_setaffinity(0,{47})
    root=Path(args.root).resolve(strict=True)
    raw=(root/'PROTOCOL_FROZEN.json').read_bytes()
    if sha(raw)!=args.protocol_sha256:
        raise ValueError('PROBE_PROTOCOL_PIN')
    protocol=json.loads(raw)
    if str(root)!=protocol['fixed_root'] or sha(Path(__file__).read_bytes())!=protocol['probe_source_sha256']:
        raise ValueError('PROBE_INSTALLATION_PIN')
    write(root/'RUN_CLAIM.json',{'protocol_sha256':args.protocol_sha256,
        'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'automatic_retry':False})
    start=time.monotonic()
    try:result=run(root,protocol)
    except BaseException as error:result={'passed':False,'error':str(error),'traceback':traceback.format_exc()}
    result.update({'protocol_sha256':args.protocol_sha256,'wall_seconds':time.monotonic()-start})
    write(root/'RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True)
    return 0 if result['passed'] else 1


if __name__=='__main__':
    raise SystemExit(main())
