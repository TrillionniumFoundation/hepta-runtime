"""Freeze functional inputs and reference bytes before any new native call."""
from pathlib import Path
import datetime
import hashlib
import json
import os
import resource
import struct
import sys
import time
from fractions import Fraction

ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'source'))
from io_support import canonical,need,sha,stable_read,write_new
from box_layout import *
from box_cases import fixed_cases,geometry_controls
from box_reference import expected_output,exact64,pack_wire,full_reference_geometry


def pin(path,raw):
    return {'path':str(path),'bytes':len(raw),'sha256':sha(raw)}


def heads(raw):
    size=struct.unpack_from('<Q',raw)[0]
    need(0<size<4096 and 8+size<len(raw),'bounded safetensors header')
    h=json.loads(raw[8:8+size]);base=8+size
    need(h['network.w2']['dtype']=='F32' and h['network.w2']['shape']==[4,48]
        and h['network.b2']['dtype']=='F32' and h['network.b2']['shape']==[4],'frozen head layout')
    out=[];offsets=[]
    w,b=h['network.w2']['data_offsets'],h['network.b2']['data_offsets']
    need(w[1]-w[0]==192*4 and b[1]-b[0]==4*4,'exact head lengths')
    for row in range(4):
        for col in range(48):offsets.append(base+w[0]+4*(48*row+col))
        offsets.append(base+b[0]+4*row)
    for offset in offsets:
        need(0<=offset<=len(raw)-4,'complete head source extent')
        out.append(struct.unpack_from('<I',raw,offset)[0])
    return out,offsets


def main(destination,workspace):
    start=time.monotonic();cpu=time.process_time()
    os.sched_setaffinity(0,{8});os.nice(15)
    resource.setrlimit(resource.RLIMIT_CPU,(20,20))
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    destination.mkdir(mode=0o700)
    def save(name,raw):
        write_new(destination/name,raw)
        return {'path':name,'bytes':len(raw),'sha256':sha(raw)}
    method=stable_read(ROOT/'MATH_AND_ABI_ZH.md',65536);method_sha=sha(method)
    cases,pos=fixed_cases(method_sha)
    synthetic_pos_count=len(pos)
    save('SYNTHETIC_ROW_IDENTITIES.json',canonical(pos)+b'\n')
    save('INDEPENDENT_REFERENCE_CONTROLS.json',canonical(geometry_controls())+b'\n')
    old=workspace/'b49_training'
    paths={
        'theta':old/'execution_local/scientific/FINAL_UNROUNDED_B49.f64le',
        'certificates':old/'storage_repair_v1/execution/scientific/F32_BOX_COORDINATE_CERTIFICATES.jsonl',
        'parent':old/'private_preparation/inputs16/BP4.safetensors',
        'reference':old/'private_preparation/inputs16/R.safetensors',
        'stored_candidate':old/'storage_repair_v1/execution/scientific/B49_ADAM_F32BOX_REPAIRED.safetensors',
        'geometry':old/'storage_repair_v1/execution/scientific/FINAL_EXACT_GEOMETRY.json',
        'original_quality_result':old/'storage_repair_v1/execution/scientific/RESULT.json'}
    originals={name:stable_read(path,1<<20) for name,path in paths.items()}
    original_pins={name:pin(paths[name],raw) for name,raw in originals.items()}
    # Copy exact authorized sources only. No H/features, masks, labels or blind rows.
    copied=[]
    for name,raw in originals.items():copied.append(save('original_'+name+'.private',raw))
    need(len(originals['theta'])==49*8,'one saved theta64 endpoint')
    theta_words=struct.unpack('<49Q',originals['theta'])
    certs=[json.loads(line) for line in originals['certificates'].splitlines()]
    need(len(certs)==49,'existing49 certificates')
    parent,offsets=heads(originals['parent'])
    reference,_=heads(originals['reference'])
    candidate,candidate_offsets=heads(originals['stored_candidate'])
    need(candidate_offsets==offsets and len(originals['parent'])==len(originals['stored_candidate']),
        'same complete model byte layout')
    allowed={off+j for off in offsets[147:] for j in range(4)}
    need(all(a==b for i,(a,b) in enumerate(zip(originals['parent'],originals['stored_candidate']))
        if i not in allowed),'all non-B49 original model bytes unchanged')
    rows=[]
    for i,(query,c) in enumerate(zip(theta_words,certs)):
        need(c['coordinate']==i and c['parent_word']==parent[147+i]
            and c['stored_word']==candidate[147+i],'old coordinate, parent and stored identity')
        need(exact64(query)==Fraction(int(c['query']['numerator']),int(c['query']['denominator'])),
            'savedtheta64 equals original exact certificate query')
        rows.append([parent[147+i],0x3fe0000000000000,query])
    old_geometry=json.loads(originals['geometry']);old_quality=json.loads(originals['original_quality_result'])
    need(old_quality['actual_paired_head_quality_qualified'] is False
        and old_quality['deployment_eligible'] is False,'prior quality rejection remains')
    geometry=full_reference_geometry(parent,reference,candidate,set(range(147,196)),4)
    old_norm=old_geometry['full196_original_R_norm2']
    need(geometry['independent_reference_squared']==[int(old_norm['numerator']),int(old_norm['denominator'])],
        'full196 exact R4 reproduces stored certificate, not only49 coordinates')
    save('EXISTING49_REFERENCE_GEOMETRY.private.json',canonical(geometry)+b'\n')
    bindings=[bytes.fromhex(method_sha),bytes.fromhex(original_pins['parent']['sha256']),
        bytes.fromhex(original_pins['theta']['sha256']),
        hashlib.sha256(b'compatibility-only; prior rejected candidate; zero new models').digest(),
        bytes.fromhex(original_pins['original_quality_result']['sha256'])]
    wire,header=pack_wire(rows,bindings)
    cases.append({'name':'existing49-stored-theta-compatibility','rows':rows,'wire':wire,
        'expected':header,'code':0,'output_bytes':OUTPUT_BYTES})
    frozen=[];reference_coordinates=0
    for ordinal,case in enumerate(cases):
        stem=f'case{ordinal:03d}'
        if case['code']==0:
            output,proof=expected_output(case['rows'],case['expected'])
            reference_coordinates+=len(case['rows'])
            save(stem+'.reference.private.json',canonical(proof)+b'\n')
            if case['name'].startswith('existing49'):
                for c,row in zip(certs,proof):
                    fields=row['fields']
                    need(fields[2:6]==[c['lower_word'],c['upper_word'],c['rn32_word'],c['stored_word']],
                        'existing49 full L/U/RN/stored four-field equality')
        else:output=b'\xa5'*case['output_bytes']
        frozen.append({'ordinal':ordinal,'name':case['name'],'expected_return':case['code'],
            'physical_rows':len(case['rows']),'output_bytes':case['output_bytes'],
            'wire':save(stem+'.wire',case['wire']),
            'binding':save(stem+'.binding',case['expected']),
            'output':save(stem+'.expected',output)})
    stored_sha=sha(struct.pack('<49I',*candidate[147:]))
    manifest={'schema':'hepta.f32box.frozen-inputs.v1','method_sha256':method_sha,
        'cases':frozen,'case_count':len(frozen),'valid_cases':sum(c['expected_return']==0 for c in frozen),
        'synthetic_boundary_coordinates':synthetic_pos_count,'reference_coordinate_evaluations':reference_coordinates,
        'original_private_inputs':original_pins,'retained_copies':copied,
        'existing49_stored_words_sha256':stored_sha,'existing_candidate_quality_admitted':False,
        'new_checkpoint_candidates':0,'new_model_calls':0,'new_training_updates':0,
        'new_candidate_search':0,'native_calls':0,'compiler_imports':0,
        'host_geometry_checks':3,'host_reference_geometry':geometry,
        'cpu_seconds':time.process_time()-cpu,'wall_seconds':time.monotonic()-start}
    for name,original in originals.items():
        need(stable_read(paths[name],1<<20)==original,'original source unchanged '+name)
    save('MANIFEST.json',canonical(manifest)+b'\n')
    print(json.dumps({k:manifest[k] for k in ['case_count','valid_cases','synthetic_boundary_coordinates',
        'reference_coordinate_evaluations','existing49_stored_words_sha256','cpu_seconds','wall_seconds']},sort_keys=True))


if __name__=='__main__':
    need(len(sys.argv)==3,'destination and workspace')
    main(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
