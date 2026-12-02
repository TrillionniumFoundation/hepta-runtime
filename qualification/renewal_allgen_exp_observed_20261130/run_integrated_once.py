#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One complete native pass against sealed traces; no Python model computation."""
import argparse
import ctypes
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import signal
import struct
import subprocess
import sys
import time
import traceback

START = time.monotonic()
SELF0 = resource.getrusage(resource.RUSAGE_SELF)
CHILD0 = resource.getrusage(resource.RUSAGE_CHILDREN)
WIDTH = dict(x85=85, z48=48, hidden49=49, logits4=4, scores6=6)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def write(path, raw):
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return dict(path=path.name, bytes=len(raw), sha256=sha(raw))


def save(path, value):
    return write(path, (json.dumps(value, indent=2, sort_keys=True, allow_nan=False)+'\n').encode())


def fixed(path, expected, cap=64 << 20):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('regular frozen file: '+str(path))
    with path.open('rb') as stream:
        raw = stream.read(cap+1)
    if len(raw)>cap or sha(raw)!=expected:
        raise ValueError('frozen bytes: '+str(path))
    return raw


def relative(root, spec):
    part = Path(spec['path'])
    if part.is_absolute() or '..' in part.parts:
        raise ValueError('relative frozen path')
    return fixed(root/part, spec['sha256'])


def state_bytes(state):
    words = []
    def integer(value):
        words.append(struct.pack('<Q', int(value) & ((1<<64)-1)))
    def real(value):
        words.append(struct.pack('<d', value))
    integer(state['tick']); integer(state['budget']); integer(state['broken'])
    integer(state['last_symbol']); real(state['last_reliability'])
    real(state['elapsed']); real(state['charges']); integer(state['terminal'])
    integer(256 if state['submitted'] is None else state['submitted'])
    integer(state['pending'] is not None)
    if state['pending'] is not None:
        integer(state['pending']['source_tick']); integer(state['pending']['due_tick'])
    integer(len(state['history']))
    for event in state['history']:
        integer(event['source_tick']); integer(event['observation_tick'])
        integer(event['observation']); real(event['reliability'])
    return b''.join(words)


def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (5, 6))
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))


def timeout(_signal, _frame):
    raise TimeoutError('60-second whole native integration budget')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--protocol', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    protocol_raw = args.protocol.read_bytes()
    p = json.loads(protocol_raw)
    if p['status']!='FROZEN_BEFORE_ONCE_ONLY_INTEGRATED_EXECUTION':
        raise ValueError('unique frozen integration protocol')
    if sha(Path(__file__).read_bytes())!=p['driver_sha256']:
        raise ValueError('frozen integration driver')
    out = args.output
    out.mkdir(exist_ok=False)
    write(out/'PROTOCOL.json', protocol_raw)
    result = dict(schema='hepta.renewal.allgen-exp-observed.v1', complete=False,
        protocol_sha256=sha(protocol_raw), graphs=[], total_rows=0,
        native_calls_attempted=0, native_calls_completed=0, native_child_reaped=True,
        python_encoder_forwards=0, python_hidden_forwards=0, python_head_forwards=0,
        python_unary_calls=0, graph_generations=0, bellman_evaluations=0,
        action_selections=0, quality_evaluations=0, gradients=0, optimizer_steps=0,
        weight_writes=0, production_changes=0, old_pr220_replayed=False,
        old_gate_changed=False, prior_unknown_attempt=p['prior_unknown_attempt'],
        prior_known_observations=p['prior_known_observations'],
        exact_total_session_cost_known=False)
    save(out/'CLAIM_BEFORE_WORK.json', result)
    counts = {k:dict(compared_words=0,mismatched_words=0,affected_graphs=0) for k in WIDTH}
    hashes = {k:{side:hashlib.sha256() for side in ('reference','native')} for k in WIDTH}
    child = None
    stage = 'SOURCE_AND_SEALED_REFERENCE_ADMISSION'
    saved_bytes = 0
    signal.signal(signal.SIGALRM, timeout)
    signal.signal(signal.SIGXCPU, timeout)
    signal.alarm(60)
    resource.setrlimit(resource.RLIMIT_CPU, (55, 56))
    try:
        if not sys.dont_write_bytecode or sys.gettrace() is not None or sys.getprofile() is not None:
            raise ValueError('unmodified interpreter mode')
        if 7 not in os.sched_getaffinity(0):
            raise ValueError('CPU7 unavailable')
        os.sched_setaffinity(0, {7})
        for key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS'):
            if os.environ.get(key)!='1':
                raise ValueError('one thread required: '+key)
        for key in ('LD_PRELOAD','LD_AUDIT','PYTHONOPTIMIZE','NPY_DISABLE_CPU_FEATURES','NPY_ENABLE_CPU_FEATURES','NPY_CPU_DISPATCH'):
            if os.environ.get(key):
                raise ValueError('numeric override: '+key)
        import numpy as np
        source = Path(p['python_source_root'])
        inputs = Path(p['inputs_root'])
        original = json.loads(fixed(source/'PROTOCOL_FROZEN.json', p['original_protocol_sha256']))
        for spec in original['source_pins']:
            relative(source, spec)
        for spec in original['input_pins']:
            relative(inputs, spec)
        if original['fit_ids']!=[11,23,37,53,71]:
            raise ValueError('all original parents/order')
        numeric = original['numeric']
        fixed(Path(sys.executable).resolve(), numeric['python_executable']['sha256'])
        fixed(np._core._multiarray_umath.__file__, numeric['numpy_sha256'])
        if np.__version__!=numeric['numpy_version']:
            raise ValueError('original NumPy loader')
        dispatch=np.lib.introspect.opt_func_info(func_name='^(exp|add|subtract|multiply|divide)$',signature='float64')
        if dispatch!=numeric['dispatch']:
            raise ValueError('original numeric admission')
        relative(inputs,numeric['mxcsr'])
        control=ctypes.CDLL(str(inputs/numeric['mxcsr']['path']))
        control.hepta_read_mxcsr.restype=ctypes.c_uint
        control.hepta_read_mxcsr.argtypes=[]
        def budget():
            if time.monotonic()-START>55:
                raise TimeoutError('complete integration reserve')
            if int(control.hepta_read_mxcsr())&0xe040:
                raise ValueError('RN/gradual mode changed')
            if saved_bytes>256<<20:
                raise ValueError('complete response byte budget')
        budget()
        result['admission']=dict(source_pins=len(original['source_pins']),input_pins=len(original['input_pins']),
            affinity=sorted(os.sched_getaffinity(0)),numpy=np.__version__,mxcsr_before=int(control.hepta_read_mxcsr()))
        native=Path(p['native_elf']['path'])
        fixed(native,p['native_elf']['sha256'],8<<20)
        build=json.loads(fixed(p['build_receipt']['path'],p['build_receipt']['sha256']))
        if not build['complete'] or build['delivery_commit']!=p['native_delivery_commit'] or build['elf']['sha256']!=p['native_elf']['sha256']:
            raise ValueError('complete exact native build')
        prior=Path(p['prior_observation_root'])
        old=json.loads(fixed(prior/'observable_once/RESULT.json',p['prior_observation_result_sha256']))
        if not old['complete'] or old['full_numeric_gate_passed'] or old['comparisons']['scores6']['mismatched_words']!=2710:
            raise ValueError('preserve original strict FAIL')
        index=json.loads(fixed(p['reference_index']['path'],p['reference_index']['sha256']))
        items=index['references']
        if len(items)!=160 or sum(x['rows'] for x in items)!=72374:
            raise ValueError('all sealed GEN rows')
        reference_lookup={(x['fit'],x['position']):x for x in items}
        if len(reference_lookup)!=160:
            raise ValueError('unique fit/GEN positions')
        for fit in original['fit_ids']:
            spec=original['fits'][str(fit)]
            model=json.loads(gzip.decompress(relative(inputs,spec['model'])))
            head=np.column_stack((np.asarray(model['network']['w2'],dtype='<f8'),np.asarray(model['network']['b2'],dtype='<f8')))
            if head.shape!=(4,49) or sha(head.tobytes())!=p['head_f64_le_sha256'][str(fit)]:
                raise ValueError('complete immutable 4x49 head')
            head_sha=sha(head.tobytes())
            graphs=spec['graphs']
            spans=sorted((g['row_start'],g['row_end']) for g in graphs)
            if len(graphs)!=32 or len({g['world_index'] for g in graphs})!=32 or len({(g['graph']['path'],g['graph']['sha256']) for g in graphs})!=32:
                raise ValueError('32 unique original worlds/graphs')
            if any(lo<0 or lo>=hi for lo,hi in spans) or any(a[1]>b[0] for a,b in zip(spans,spans[1:])):
                raise ValueError('complete disjoint GEN spans')
            model_json=canonical(model)
            fit_rows=0
            for position,graph_spec in enumerate(graphs):
                budget()
                item=reference_lookup[(fit,position)]
                if item['original_graph']!=graph_spec or item['world_index']!=graph_spec['world_index']:
                    raise ValueError('original frozen graph identity/order')
                folder=out/item['path']
                folder.mkdir(parents=True,exist_ok=False)
                old_folder=prior/'observable_once'/item['path']
                old_record=json.loads(fixed(old_folder/'RESULT.json',item['record_sha256']))
                fixed(old_folder/'REFERENCE_SEALED_BEFORE_NATIVE.json',item['sealed_before_native_sha256'])
                reference_bytes=fixed(old_folder/'REFERENCE.npz',item['reference_trace']['sha256'])
                with np.load(io.BytesIO(reference_bytes),allow_pickle=False) as archive:
                    reference={k:archive[k] for k in WIDTH}
                graph=json.loads(gzip.decompress(relative(inputs,graph_spec['graph'])))
                states=graph['states'];n=len(states)
                if n!=item['rows'] or n!=graph_spec['row_end']-graph_spec['row_start'] or not 0<n<=1024:
                    raise ValueError('complete original state list')
                if sha(canonical(graph['keys']).encode())!=graph_spec['state_order_sha256']:
                    raise ValueError('original graph key order')
                state_hashes=[sha(state_bytes(state)) for state in states]
                if len(set(state_hashes))!=n or state_hashes!=old_record['state_hashes']:
                    raise ValueError('same complete F64 state word order')
                for key,array in reference.items():
                    if array.dtype!=np.dtype('<f8') or array.shape!=(n,WIDTH[key]) or not np.isfinite(array).all():
                        raise ValueError('complete saved reference: '+key)
                    if sha(array.tobytes())!=old_record['comparisons'][key]['reference_sha256']:
                        raise ValueError('old reference words: '+key)
                public_json=canonical(graph['public']);states_json=canonical(states)
                request=dict(profile='hepta.renewal.allgen-exp-supplied-state-f64.v1',checkpoint_json=model_json,
                    expected_checkpoint_sha256=sha(model_json.encode()),expected_head_f64_le_sha256=head_sha,
                    public_json=public_json,expected_public_sha256=sha(public_json.encode()),states_json=states_json,
                    expected_states_json_sha256=sha(states_json.encode()),
                    reference_z_bits=np.ascontiguousarray(reference['z48']).view('<u8').tolist(),
                    expected_reference_z_f64_le_sha256=sha(reference['z48'].tobytes()))
                payload=canonical(request).encode()
                if len(payload)>6<<20:
                    raise ValueError('bounded request')
                old_request=dict(request,profile='hepta.renewal.allgen-supplied-state-f64.v1')
                if sha(canonical(old_request).encode())!=old_record['request_sha256']:
                    raise ValueError('only native profile changed in original request')
                record=dict(fit=fit,position=position,world_index=item['world_index'],rows=n,
                    original_graph=graph_spec,reference_trace=item['reference_trace'],prior_record_sha256=item['record_sha256'],
                    request_bytes=len(payload),request_sha256=sha(payload),state_order_unchanged=True,complete_head_sha256=head_sha)
                save(folder/'CLAIM_BEFORE_NATIVE.json',record)
                stage='fit_'+str(fit)+'_world_'+str(item['world_index'])
                result['native_calls_attempted']+=1
                begin=time.monotonic()
                child=subprocess.Popen([str(native)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    start_new_session=True,preexec_fn=limits)
                result['native_child_reaped']=False
                try:
                    stdout,stderr=child.communicate(payload,timeout=7)
                except subprocess.TimeoutExpired:
                    try:os.killpg(child.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    stdout,stderr=child.communicate(timeout=2)
                    result['native_child_reaped']=True
                    write(folder/'TIMEOUT_STDOUT.bin',stdout);write(folder/'TIMEOUT_STDERR.bin',stderr)
                    raise TimeoutError('native child budget; no retry')
                result['native_child_reaped']=True
                record.update(native_wall_seconds=time.monotonic()-begin,native_returncode=child.returncode,
                    native_stdout_bytes=len(stdout),native_stdout_sha256=sha(stdout))
                native_saved=write(folder/'NATIVE.json.gz',gzip.compress(stdout,compresslevel=1,mtime=0))
                saved_bytes+=native_saved['bytes']
                record['complete_native_response']=native_saved
                record['stderr']=write(folder/'NATIVE_STDERR.bin',stderr)
                if child.returncode or stderr or len(stdout)>16<<20:
                    save(folder/'FAILED_RECORD.json',record)
                    raise ValueError('bounded complete native response')
                actual=json.loads(stdout)
                if actual['schema']!=request['profile'] or actual['fit']!=fit or len(actual['rows'])!=n:
                    raise ValueError('native complete shape/profile')
                for a,b in [('checkpoint_sha256','expected_checkpoint_sha256'),('public_sha256','expected_public_sha256'),('states_json_sha256','expected_states_json_sha256'),('reference_z_f64_le_sha256','expected_reference_z_f64_le_sha256'),('head_f64_le_sha256','expected_head_f64_le_sha256')]:
                    if actual[a]!=request[b]:raise ValueError('native input identity: '+a)
                if [row['state_bits_sha256'] for row in actual['rows']]!=state_hashes:
                    raise ValueError('native state bit identity')
                if (actual['mxcsr_before']|actual['mxcsr_after'])&0xe040:
                    raise ValueError('native RN/gradual mode')
                if actual['hidden_forwards']!=n or actual['head_forwards']!=n or actual['tanh_fused_words']!=96*n or actual['tanh_unfused_words']!=96*n:
                    raise ValueError('full native work accounting')
                for key in ('graph_generations','teacher_representatives','bellman_cache_states','action_selections','gradients','optimizer_steps','weight_writes'):
                    if actual[key]:raise ValueError('unexpected native work: '+key)
                comparisons={}
                for key,width in WIDTH.items():
                    observed=np.asarray([row[key] for row in actual['rows']],dtype='<u8')
                    if observed.shape!=(n,width) or not np.isfinite(observed.view('<f8')).all():
                        raise ValueError('native finite exact width: '+key)
                    expected=np.ascontiguousarray(reference[key]).view('<u8')
                    unequal=int(np.count_nonzero(expected!=observed))
                    hashes[key]['reference'].update(expected.tobytes());hashes[key]['native'].update(observed.tobytes())
                    comparisons[key]=dict(compared_words=expected.size,mismatched_words=unequal,
                        reference_sha256=sha(expected.tobytes()),native_sha256=sha(observed.tobytes()))
                    counts[key]['compared_words']+=expected.size;counts[key]['mismatched_words']+=unequal
                    counts[key]['affected_graphs']+=int(unequal>0)
                # Reused diagnostic output must retain exactly its earlier full words.
                for output_key,old_key in [('reference_z_fused48','same_z_fused48'),('reference_z_unfused48','same_z_unfused48')]:
                    words=np.asarray([row[output_key] for row in actual['rows']],dtype='<u8')
                    if words.shape!=(n,48) or sha(words.tobytes())!=old_record['comparisons'][old_key]['observed_sha256']:
                        raise ValueError('unchanged prior same-z diagnostic: '+old_key)
                record.update(comparisons=comparisons,native_work={k:v for k,v in actual.items() if k!='rows'},
                    full_numeric_gate_passed=all(x['mismatched_words']==0 for x in comparisons.values()))
                saved=save(folder/'RESULT.json',record)
                summary=dict(fit=fit,world_index=item['world_index'],position=position,rows=n,path=item['path'],
                    result_sha256=saved['sha256'],full_numeric_gate_passed=record['full_numeric_gate_passed'],
                    mismatch_words={k:v['mismatched_words'] for k,v in comparisons.items()})
                result['graphs'].append(summary);result['native_calls_completed']+=1
                result['total_rows']+=n;fit_rows+=n
                print(canonical(summary),flush=True)
            if fit_rows!=p['rows_per_fit'][str(fit)]:
                raise ValueError('all original rows per parent')
        if result['total_rows']!=72374 or len(result['graphs'])!=160:
            raise ValueError('whole original GEN completion')
        budget();fixed(native,p['native_elf']['sha256'],8<<20)
        if args.protocol.read_bytes()!=protocol_raw:
            raise ValueError('protocol unchanged')
        result['complete']=True
        result['full_numeric_gate_passed']=all(x['mismatched_words']==0 for x in counts.values())
        result['scope']='New complete native X85/z48/H49/logits4/scores6 path on all original five-parent GEN state lists. No fresh graph/domain, action/value execution, model-quality gain, or production adoption.'
        result['admission']['mxcsr_after']=int(control.hepta_read_mxcsr())
        stage='COMPLETE_ONCE_ONLY_NATIVE_INTEGRATION'
    except BaseException:
        result['error']=traceback.format_exc()
    finally:
        signal.alarm(0)
        if child is not None and not result['native_child_reaped']:
            try:
                try:os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                stdout,stderr=child.communicate(timeout=2)
                result['native_child_reaped']=True
                write(out/'CLEANUP_STDOUT.bin',stdout);write(out/'CLEANUP_STDERR.bin',stderr)
            except BaseException as error:
                result['cleanup_error']=repr(error)
        own=resource.getrusage(resource.RUSAGE_SELF);children=resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(stage=stage,counts=counts,ordered_hashes={k:{s:h.hexdigest() for s,h in x.items()} for k,x in hashes.items()},
            complete_native_response_bytes=saved_bytes,observable_wall_seconds_prefinal=time.monotonic()-START,
            own_user_seconds=own.ru_utime-SELF0.ru_utime,own_system_seconds=own.ru_stime-SELF0.ru_stime,
            child_user_seconds=children.ru_utime-CHILD0.ru_utime,child_system_seconds=children.ru_stime-CHILD0.ru_stime,
            peak_rss_kib=own.ru_maxrss,final_serialization_tail_unobserved=True)
        save(out/'RESULT.json',result)
        print(json.dumps({k:result.get(k) for k in ('complete','full_numeric_gate_passed','stage','error','total_rows')},sort_keys=True),flush=True)
    return 0 if result['complete'] and result['full_numeric_gate_passed'] else 1


if __name__=='__main__':
    raise SystemExit(main())
