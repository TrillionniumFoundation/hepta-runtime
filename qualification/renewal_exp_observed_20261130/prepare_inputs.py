#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Freeze exact public grid controls and previously sealed actual logits only."""
from pathlib import Path
from fractions import Fraction
import hashlib
import io
import json
import math
import struct
import time
import numpy as np

ROOT=Path(__file__).resolve().parent
OUT=ROOT/'frozen_inputs'
PRIOR=Path('/tmp/hepta_allgen_recovery_20261130/observable_once')
OLD_RESULT_SHA='58474da7519e25986a498ece81738f60921832c083d0c63544ce7bc02949634b'
L=struct.unpack('<d',struct.pack('<Q',0x3ff71547652b82fe))[0]
LF=Fraction.from_float(L)
def sha(b):return hashlib.sha256(b).hexdigest()
def write(name,b):
    with (OUT/name).open('xb') as stream:stream.write(b)
    return dict(path=name,bytes=len(b),sha256=sha(b))
def exact_q(logit):
    argument=-min(max(logit,-700.0),700.0)
    exact=16*Fraction.from_float(argument)*LF
    return exact.numerator//exact.denominator
def frame(words):return b'HXPCMP1\0'+struct.pack('<I',len(words)//8)+words
def fixed(path,want):
    raw=path.read_bytes()
    if sha(raw)!=want:raise ValueError('sealed prior bytes: '+str(path))
    return raw

started=time.monotonic();OUT.mkdir(exist_ok=False)
public=[];seen=set();categories={}
def add(value,category):
    word=struct.pack('<d',value)
    if word in seen:return
    assert math.isfinite(value);seen.add(word);public.append(value)
    categories[category]=categories.get(category,0)+1
for value in [0.0,-0.0,700.0,-700.0,701.0,-701.0,
              float.fromhex('0x1.fffffffffffffp+1023'),-float.fromhex('0x1.fffffffffffffp+1023'),
              float.fromhex('0x0.fffffffffffffp-1022'),-float.fromhex('0x0.fffffffffffffp-1022')]:add(value,'explicit_extremes')
for exponent in range(-1074,10):
    value=math.ldexp(1.0,exponent)
    add(value,'all_supported_binary_powers');add(-value,'all_supported_binary_powers')
for q in range(-16159,16159):
    boundary=float(Fraction(q,16)/LF)
    for argument in [math.nextafter(boundary,-math.inf),boundary,math.nextafter(boundary,math.inf)]:
        if abs(argument)<=700:add(-argument,'each_reduction_boundary_and_neighbors')
assert 0<len(public)<=100000
public_raw=struct.pack('<'+str(len(public))+'d',*public)
public_q=struct.pack('<'+str(len(public))+'q',*(exact_q(x) for x in public))
files=dict(public_input=write('PUBLIC_INPUT.f64le',public_raw),public_q=write('PUBLIC_Q.i64le',public_q),
           public_frame=write('PUBLIC_FRAME.bin',frame(public_raw)))
prior=json.loads(fixed(PRIOR/'RESULT.json',OLD_RESULT_SHA))
assert prior['complete'] and not prior['full_numeric_gate_passed'] and len(prior['graphs'])==160
logits=[];targets=[];old_scores=[];all_logits=[];offsets=[];start=0
for item in prior['graphs']:
    folder=PRIOR/item['path'];record=json.loads((folder/'RESULT.json').read_bytes())
    raw=fixed(folder/record['reference_trace']['path'],record['reference_trace']['sha256'])
    with np.load(io.BytesIO(raw),allow_pickle=False) as archive:
        logits4=archive['logits4'];scores6=archive['scores6']
    assert logits4.shape==(item['rows'],4) and scores6.shape==(item['rows'],6)
    for key,array in [('logits4',logits4),('scores6',scores6)]:
        assert array.dtype==np.dtype('<f8') and np.isfinite(array).all()
        assert sha(np.ascontiguousarray(array).tobytes())==record['comparisons'][key]['reference_sha256']
    baseline=scores6.view('<u8').ravel().copy();diff=record['comparisons']['scores6']
    if diff['mismatched_words']:
        d=diff['complete_sparse_difference']
        with np.load(io.BytesIO(fixed(folder/d['path'],d['sha256'])),allow_pickle=False) as archive:
            index=archive['flat_index'];old=archive['reference_words'];new=archive['observed_words']
        assert np.array_equal(baseline[index],old);baseline[index]=new
    assert sha(baseline.tobytes())==diff['observed_sha256']
    baseline=baseline.view('<f8').reshape(-1,6)
    all_logits.append(np.ascontiguousarray(logits4).tobytes())
    logits.append(np.ascontiguousarray(logits4[:,3]).tobytes())
    targets.append(np.ascontiguousarray(scores6[:,4:6]).tobytes())
    old_scores.append(np.ascontiguousarray(baseline[:,4:6]).tobytes())
    offsets.append(dict(fit=item['fit'],world_index=item['world_index'],start=start,end=start+item['rows'],
                        original_record_path=item['path'],original_reference_sha256=record['reference_trace']['sha256']))
    start+=item['rows']
actual=b''.join(logits);target=b''.join(targets);old=b''.join(old_scores)
assert start==72374 and sha(b''.join(all_logits))==prior['comparisons']['logits4']['ordered_reference_sha256']
files.update(actual_input=write('ACTUAL_INPUT.f64le',actual),actual_frame=write('ACTUAL_FRAME.bin',frame(actual)),
    actual_reference_scores2=write('ACTUAL_REFERENCE_SCORE2.f64le',target),
    actual_failed_native_scores2=write('ACTUAL_FAILED_NATIVE_SCORE2.f64le',old),
    actual_q=write('ACTUAL_Q.i64le',struct.pack('<72374q',*(exact_q(x) for x in np.frombuffer(actual,dtype='<f8')))),
    actual_graph_offsets=write('ACTUAL_GRAPH_OFFSETS.json',(json.dumps(offsets,indent=2,sort_keys=True)+'\n').encode()))
record=dict(schema='hepta.renewal.clipped-exp-frozen-inputs.v1',source_sha256=sha(Path(__file__).read_bytes()),
    public_count=len(public),public_categories=categories,public_order='Explicit extremes; signed binary powers -1074..9; all q=-16159..16158 boundaries and nearest float neighbors, deduplicated by input F64 word in insertion order.',
    public_q_oracle='Exact Python Fraction from F64 words, floor of 16*(-clamp(logit,-700,700))*exact_F64_L',
    actual_count=start,actual_graphs=len(offsets),actual_source_result_sha256=OLD_RESULT_SHA,
    actual_source_protocol_sha256=prior['protocol_sha256'],actual_all_four_logits_ordered_sha256=sha(b''.join(all_logits)),
    existing_failed_native_score_words=2710,files=files,
    preparation_wall_seconds=time.monotonic()-started,model_forwards=0,unary_evaluations=0,
    entropy_calls=0,gradients=0,parameters_changed=0,old_attempt_cost='UNKNOWN',
    prior_known_observable_wall_seconds=23.505384035001043,prior_known_observable_cpu_seconds=23.323087)
write('INPUTS.json',(json.dumps(record,indent=2,sort_keys=True)+'\n').encode())
print(json.dumps({k:record[k] for k in ['public_count','public_categories','actual_count','actual_graphs','preparation_wall_seconds','model_forwards','unary_evaluations']},sort_keys=True))
