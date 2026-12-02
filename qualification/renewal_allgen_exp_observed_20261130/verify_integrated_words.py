#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read all saved native responses and references; zero model or unary calls."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import resource
import time
import numpy as np

ROOT = Path(__file__).resolve().parent
START = time.monotonic()
USAGE = resource.getrusage(resource.RUSAGE_SELF)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    if sha(data) != expected:
        raise ValueError('saved bytes changed: '+str(path))
    return data


def main():
    protocol = json.loads(checked(ROOT/'PROTOCOL.json',
        '814ce255013b181d6bd67dcb55faf2bd6b2dc9ddcbc41127281b2e69d34adaf5'))
    result = json.loads(checked(ROOT/'actual_once/RESULT.json',
        '5ae51b6f11efe1d4b254154184500e4fba11d7fa37f1b213da279d7721701ccf'))
    if not result['complete'] or not result['full_numeric_gate_passed']:
        raise ValueError('complete full gate required')
    index = json.loads(checked(Path(protocol['reference_index']['path']),protocol['reference_index']['sha256']))
    prior = Path(protocol['prior_observation_root'])/'observable_once'
    records = {x['path']:x for x in index['references']}
    widths = dict(x85=85,z48=48,hidden49=49,logits4=4,scores6=6)
    count = {k:0 for k in widths}
    digests = {k:hashlib.sha256() for k in widths}
    per_fit = {}
    for graph in result['graphs']:
        folder=ROOT/'actual_once'/graph['path']
        record=json.loads(checked(folder/'RESULT.json',graph['result_sha256']))
        spec=records[graph['path']]
        response=record['complete_native_response']
        compressed=checked(folder/response['path'],response['sha256'])
        stdout=gzip.decompress(compressed)
        if len(stdout)!=record['native_stdout_bytes'] or sha(stdout)!=record['native_stdout_sha256']:
            raise ValueError('lossless native stdout')
        native=json.loads(stdout)
        reference=checked(prior/graph['path']/'REFERENCE.npz',spec['reference_trace']['sha256'])
        old_record=json.loads(checked(prior/graph['path']/'RESULT.json',spec['record_sha256']))
        if [row['state_bits_sha256'] for row in native['rows']]!=old_record['state_hashes']:
            raise ValueError('unchanged state bit identities')
        n=graph['rows']
        with np.load(io.BytesIO(reference),allow_pickle=False) as archive:
            for field,width in widths.items():
                expected=np.ascontiguousarray(archive[field],dtype='<f8').view('<u8')
                observed=np.asarray([row[field] for row in native['rows']],dtype='<u8')
                if expected.shape!=(n,width) or observed.shape!=expected.shape or not np.array_equal(expected,observed):
                    raise ValueError('complete exact word comparison: '+graph['path']+':'+field)
                if sha(observed.tobytes())!=record['comparisons'][field]['native_sha256']:
                    raise ValueError('native words match receipt')
                count[field]+=expected.size
                digests[field].update(observed.tobytes())
        fit=per_fit.setdefault(str(graph['fit']),dict(graphs=0,rows=0,mismatched_words=0))
        fit['graphs']+=1;fit['rows']+=n
    for field in widths:
        if count[field]!=result['counts'][field]['compared_words'] or digests[field].hexdigest()!=result['ordered_hashes'][field]['native']:
            raise ValueError('all-GEN ordered comparison extent')
    if any(v['graphs']!=32 or v['rows']!=protocol['rows_per_fit'][k] for k,v in per_fit.items()):
        raise ValueError('complete five-parent extent')
    now=resource.getrusage(resource.RUSAGE_SELF)
    out=dict(schema='hepta.renewal.allgen-exp-independent-readback.v1',passed=True,
        result_sha256='5ae51b6f11efe1d4b254154184500e4fba11d7fa37f1b213da279d7721701ccf',
        compared_words=count,total_compared_words=sum(count.values()),mismatched_words=0,
        per_fit=per_fit,model_calls=0,native_calls=0,unary_calls=0,graph_generations=0,
        actions=0,DP=0,gradient_steps=0,weight_writes=0,
        wall_seconds=time.monotonic()-START,
        cpu_seconds=now.ru_utime+now.ru_stime-USAGE.ru_utime-USAGE.ru_stime)
    with (ROOT/'INDEPENDENT_READBACK.json').open('x') as stream:
        json.dump(out,stream,indent=2,sort_keys=True);stream.write('\n')
    print(json.dumps(out,sort_keys=True))


if __name__=='__main__':
    main()
