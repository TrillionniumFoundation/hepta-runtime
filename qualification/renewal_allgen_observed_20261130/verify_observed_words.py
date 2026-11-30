#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent lossless readback; no model, activation, gradient, or DP calls."""
from pathlib import Path
import hashlib
import io
import json
import resource
import time
import numpy as np

ROOT=Path(__file__).resolve().parent
RUN=ROOT/'observable_once'
FIELDS=('cache_hidden49','x85','z48','hidden49','logits4','scores6','same_z_fused48','same_z_unfused48')
def sha(b):return hashlib.sha256(b).hexdigest()
started=time.monotonic();before=resource.getrusage(resource.RUSAGE_SELF)
result_raw=(RUN/'RESULT.json').read_bytes();result=json.loads(result_raw)
protocol=json.loads((RUN/'PROTOCOL.json').read_bytes())
assert result['complete'] and len(result['graphs'])==160 and result['total_rows']==72374
counts={f:dict(compared_words=0,mismatched_words=0,affected_graphs=0) for f in FIELDS}
hashes={f:{s:hashlib.sha256() for s in ('reference','observed')} for f in FIELDS}
byfit={};score_columns={};score_rows=0;seen=set()
for item in result['graphs']:
    folder=RUN/item['path'];folder.resolve().relative_to(RUN.resolve())
    record=json.loads((folder/'RESULT.json').read_bytes())
    identity=(record['fit'],record['world_index'])
    assert identity==(item['fit'],item['world_index']) and identity not in seen
    seen.add(identity)
    trace=(folder/record['reference_trace']['path']).read_bytes()
    assert sha(trace)==record['reference_trace']['sha256']
    with np.load(io.BytesIO(trace),allow_pickle=False) as archive:
        assert set(archive.files)=={'x85','z48','hidden49','logits4','scores6'}
        matrices={key:archive[key] for key in archive.files}
    for field in FIELDS:
        if field=='cache_hidden49':a=matrices['hidden49']
        elif field.startswith('same_z_'):a=matrices['hidden49'][:,:48]
        else:a=matrices[field]
        a=np.ascontiguousarray(a);r=record['comparisons'][field]
        assert a.dtype==np.dtype('<f8') and np.isfinite(a).all()
        assert list(a.shape)==r['shape'] and len(a)==item['rows'] and a.size==r['compared_words']
        reference=a.tobytes();assert sha(reference)==r['reference_sha256']
        words=a.view('<u8').ravel().copy();n=0
        if r['mismatched_words']:
            d=r['complete_sparse_difference'];raw=(folder/d['path']).read_bytes()
            assert len(raw)==d['bytes'] and sha(raw)==d['sha256']
            with np.load(io.BytesIO(raw),allow_pickle=False) as archive:
                assert set(archive.files)=={'flat_index','reference_words','observed_words'}
                index,old,new=(archive[k] for k in ('flat_index','reference_words','observed_words'))
            n=len(index)
            assert n and index.dtype==np.dtype('<u4') and old.dtype==np.dtype('<u8') and new.dtype==np.dtype('<u8')
            assert index.ndim==1 and index.shape==old.shape==new.shape
            assert int(index[-1])<len(words) and np.all(index[1:]>index[:-1])
            assert np.array_equal(words[index],old) and np.all(old!=new)
            words[index]=new
            if field=='scores6':
                score_rows+=len(np.unique(index//6))
                for column in index%6:score_columns[int(column)]=score_columns.get(int(column),0)+1
        assert n==r['mismatched_words'] and r['bit_equal']==(n==0)
        assert np.isfinite(words.view('<f8')).all()
        observed=words.tobytes();assert sha(observed)==r['observed_sha256']
        hashes[field]['reference'].update(reference);hashes[field]['observed'].update(observed)
        counts[field]['compared_words']+=int(a.size);counts[field]['mismatched_words']+=n
        counts[field]['affected_graphs']+=int(n!=0)
    fit=byfit.setdefault(str(item['fit']),dict(graphs=0,rows=0,scores_mismatched_words=0,unfused_mismatched_words=0))
    fit['graphs']+=1;fit['rows']+=item['rows']
    fit['scores_mismatched_words']+=record['comparisons']['scores6']['mismatched_words']
    fit['unfused_mismatched_words']+=record['comparisons']['same_z_unfused48']['mismatched_words']
for field in FIELDS:
    for key,value in counts[field].items():assert value==result['comparisons'][field][key]
    for side in ('reference','observed'):assert hashes[field][side].hexdigest()==result['comparisons'][field]['ordered_'+side+'_sha256']
assert {f:v['rows'] for f,v in byfit.items()}==protocol['rows_per_fit']
gate=all(counts[f]['mismatched_words']==0 for f in FIELDS[:-1])
assert gate==result['full_numeric_gate_passed']
after=resource.getrusage(resource.RUSAGE_SELF)
receipt=dict(schema='hepta.renewal.observable-allgen-independent-word-readback.v1',passed=True,
    full_numeric_gate_passed=gate,graphs=160,states=72374,all_observed_words_losslessly_restored=True,
    result_sha256=sha(result_raw),readback_source_sha256=sha(Path(__file__).read_bytes()),
    counts=counts,by_fit=byfit,scores_mismatch_columns=score_columns,scores_affected_rows=score_rows,
    model_calls=0,unary_calls=0,gradients=0,DP=0,
    wall_seconds=time.monotonic()-started,cpu_user_seconds=after.ru_utime-before.ru_utime,
    cpu_system_seconds=after.ru_stime-before.ru_stime,old_attempt_cost='UNKNOWN')
with (ROOT/'INDEPENDENT_READBACK.json').open('x') as stream:json.dump(receipt,stream,indent=2,sort_keys=True);stream.write('\n')
print(json.dumps(receipt,sort_keys=True))
