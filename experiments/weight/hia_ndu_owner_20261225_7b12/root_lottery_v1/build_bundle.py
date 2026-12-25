# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Recover existing complete artifacts; no model, optimizer, DP or RNG calls."""
from pathlib import Path
import json
import os
import zipfile
from bundle_contract import *


def build(destination, science, support_zip, safe_file, e6_file, parameters):
    destination=Path(destination)
    destination.mkdir(parents=True,exist_ok=False)
    science=Path(science)
    data={}
    raw=Path(support_zip).read_bytes()
    if pin(raw)['sha256']!='fc1072463d66ab1a85eddde2353db431b0dc0f5c6756c58c92caec577cd31a94':
        raise ValueError('original support input identity mismatch')
    with zipfile.ZipFile(support_zip) as z:
        for name in ['world.json.gz','PROGRAM.private.json','CLOSURE_LAYOUT.private.json',
                'AUGMENTED_KEYS.private.json','PROVENANCE.json']+[f'CLOSURE_PART{i}.private.bin'for i in range(4)]:
            data[name]=z.read(name)
        data['POLICIES_SOURCE.private.json']=z.read('POLICIES.private.json')
        data['SUPPORT_MANIFEST.json']=z.read('MANIFEST.json')
    data['SUPPORT_CANDIDATE.private.json']=Path(safe_file).read_bytes()
    if pin(data['SUPPORT_CANDIDATE.private.json'])['sha256']!='5fcbe59369b252ff62020a2575fc62aabcc155baa658d86376cafe44e049a1cf':
        raise ValueError('original support policy identity mismatch')
    control=json.loads(data['POLICIES_SOURCE.private.json'])
    safe=json.loads(data['SUPPORT_CANDIDATE.private.json'])
    for name,value in [('global',control['selected_policy']),('e6',control['inherited_policies']['e6']),
            ('safe',safe['policies']['support_safe'])]:
        words=bytes.fromhex(value['hex'])
        if pin(words)!={k:value[k]for k in ('bytes','sha256')}:
            raise ValueError('complete policy decode mismatch')
        data[name+'.policy']=words
    if data['e6.policy']!=bytes.fromhex(safe['parent']['hex']):
        raise ValueError('E6 baseline is not the support input parent')
    data['MODEL.e6.json.gz']=Path(e6_file).read_bytes()
    data['PARAMETERS.q48le']=Path(parameters).read_bytes()
    files={'PROTOCOL.json':'SCIENCE_PROTOCOL.json','run/RESULT.json':'SCIENCE_RESULT.json',
        'INDEPENDENT_AUDIT.json':'SCIENCE_AUDIT.json','run/Q32_EVIDENCE.private.json':'Q32_EVIDENCE.private.json',
        'run/CANDIDATE.private.json':'MIX_CANDIDATE.private.json','run/MIX_Q48.f64le':'MIX_Q48.f64le'}
    for old,new in files.items():data[new]=(science/old).read_bytes()
    with zipfile.ZipFile(science/'INPUT.private.zip') as z:
        for law in LAWS:
            for label in ('e6','safe','global'):data[f'{law}_{label}.pmf.bin']=z.read(f'{law}_{label}.bin')
    for law in LAWS:
        for kind in ('budget_input','budget_expected'):
            data[f'{law}.{kind}.bin']=(science/'run'/f'{law}.{kind}.private.bin').read_bytes()
    assert set(data)==REQUIRED
    manifest={'schema':SCHEMA,'scope':SCOPE,'grid':Q,'quality_reference':'e6','rollback_parent':'safe-k0',
        'private_prices':'unknown; fixed gamma=1/4,c=1/100 is a research preference; lottery overhead unpriced',
        'files':{n:pin(v)for n,v in data.items()},'origins':{'support_input':pin(raw),
        'source_inputs_are_existing_frozen_artifacts':True,'new_model_DP_gradients_worlds':0}}
    for name,raw in data.items():
        with (destination/name).open('xb')as f:f.write(raw);f.flush();os.fsync(f.fileno())
    body=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    with (destination/'MANIFEST.json').open('xb')as f:f.write(body);f.flush();os.fsync(f.fileno())
    Bundle(destination,pin(body)['sha256'])
    return {'manifest':pin(body),'artifacts':len(data),'artifact_bytes':sum(map(len,data.values())),
        'new_model_DP_gradients_worlds':0,'full_E6_decoded_sha256':MODEL_JSON_SHA}
