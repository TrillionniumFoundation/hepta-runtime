"""Run the new native finite-space synthesizer against a full exact oracle."""
from collections import Counter
import ctypes as ct
from fractions import Fraction as F
from hashlib import sha256
import json
from pathlib import Path
import struct
import time
import numpy as np
from .native import Native
from .oracle import evaluate,frame,value

ROOT=Path(__file__).resolve().parent


def bits(x):return struct.unpack('<I',struct.pack('<f',float(x)))[0]


def main():
    output_path=ROOT/'qualification.json'
    if output_path.exists():raise FileExistsError('create-only qualification result')
    approved=sha256((ROOT/'target/build.json').read_bytes()).hexdigest()
    native=Native(approved)
    try:Native('0'*64)
    except ValueError:unapproved_rejected=True
    else:raise AssertionError('unapproved build loaded')
    cases=[]
    initial=[0x3f800000,0xbe1d89d9,0xbe6c4ec5]
    coefficients=[[1,2,3],[2,4,6],[1,0,0]]
    targets=[0,0,2**26]
    relaxed=(F(269231,250000)*2**52).__floor__()
    exact_min=(F(14,13)*2**52).__floor__()
    for label,budget,radius in [('repair',relaxed,2),('real_minimum',exact_min,2),
                                ('zero_radius',relaxed,0),('wide_radius',relaxed,4)]:
        cases.append((label,frame(initial,coefficients,targets,budget,u=1,v=2,radius=radius)))
    cases.append(('lexicographic_tie',frame([bits(.25),bits(.25)],[[1,1]],
                                           [2**25+2],2**59,radius=1)))
    cases.append(('distance_tie_break',frame([bits(np.nextafter(np.float32(.25),np.float32(0))),bits(.25)+1],
                                            [[1,1]],[2**25+2],2**59,radius=2)))
    cases.append(('unconstrained',frame(initial,[],[],2**59,u=1,v=2,radius=2)))
    rng=np.random.default_rng(20261217)
    for i in range(256):
        magnitudes=rng.integers(2**24,2**27,size=8)
        signs=rng.choice([-1,1],size=8)
        stored=np.asarray(magnitudes*signs/2**26,dtype=np.float32)
        words=stored.view(np.uint32).tolist();scaled=[int(value(w)*2**26) for w in words]
        c=rng.integers(-8,9,size=(2,8)).tolist()
        t=[sum(a*b for a,b in zip(row,scaled,strict=True)) for row in c]
        norm=sum(x*x for x in scaled);budget=norm
        if i%4==1:t[0]+=1
        elif i%4==2:budget-=1
        elif i%4==3:c=[[0]*8,[0]*8];t=[0,0]
        cases.append((f'random_{i}',frame(words,c,t,budget,u=0,v=7,radius=2)))
    safe=frame([bits(1),bits(.25),bits(-.25)],[[1,0,0]],[2**26],2**59,u=1,v=2)
    cases.extend([('short',safe[:-1]),('long',safe+b'\0')])
    mutations=[('n_one',0,b'\1'),('n_nine',0,b'\x09'),('m_nine',1,b'\x09'),
               ('same_index',2,b'\x02'),('reversed_index',2,b'\x03'),('index_outside',3,b'\x03'),
               ('radius_above',4,b'\x05'),('budget_high',15,b'\xff'),
               ('budget_above',8,(2**59+1).to_bytes(8,'little')),
               ('coefficient_above',48,b'\x11'),('target_high',119,b'\xff'),
               ('target_above',112,(2**35+1).to_bytes(8,'little'))]
    for label,word in [('nan',0x7fc00001),('infinite',0x7f800000),('off_grid',bits(2**-27)),
                       ('subnormal',1),('above_four',bits(4)+1),('mutable_zero',0),
                       ('mutable_negative_zero',0x80000000),('mutable_too_small',bits(.0625))]:
        mutations.append((label,20,word.to_bytes(4,'little')))
    for label,offset,replacement in mutations:
        data=bytearray(safe);data[offset:offset+len(replacement)]=replacement
        cases.append((label,bytes(data)))
    records=[];started=time.perf_counter()
    for label,image in cases:
        expected=evaluate(image);observed=native.check(image)
        if expected!=observed:raise AssertionError((label,expected,observed))
        records.append({'case':label,'input_sha256':sha256(image).hexdigest(),'status':observed[0],
                        'native_result':observed[1]})
    repaired=next(x for x in records if x['case']=='repair')
    if repaired['status']!=0 or repaired['native_result']['words'][:3]!=[0x3f800000,0xbe1d89da,0xbe6c4ec4]:
        raise AssertionError('fixed serialized repair optimum')
    for label in ('real_minimum','zero_radius'):
        if next(x for x in records if x['case']==label)['status']!=6:raise AssertionError(label)
    shared=ct.create_string_buffer(safe,len(safe))
    alias=int(native.function(ct.addressof(shared),len(safe),ct.addressof(shared),64))
    if not alias or shared.raw!=safe:raise AssertionError('alias guard')
    oversized=ct.create_string_buffer(bytes(4097),4097)
    target=(ct.c_ubyte*64)(*([0xA5]*64))
    extent=int(native.function(ct.addressof(oversized),4097,ct.addressof(target),64))
    if not extent or bytes(target)!=bytes([0xA5]*64):raise AssertionError('extent guard')
    result={'schema':'hepta.wsp22.dyadic-synthesis.qualification.v1','native':native.identity,
      'profile_sha256':sha256((ROOT/'PROFILE.json').read_bytes()).hexdigest(),
      'oracle_sha256':sha256((ROOT/'oracle.py').read_bytes()).hexdigest(),
      'runner_sha256':sha256(Path(__file__).read_bytes()).hexdigest(),
      'logical_cases':len(records),'exact_matches':len(records),
      'status_counts':dict(Counter(x['status'] for x in records)),
      'finite_candidates_visited':sum((x['native_result'] or {}).get('metrics',[0,0,0,0])[2] for x in records),
      'abi_rejections':{'alias':alias,'oversized':extent},'unapproved_build_rejected_before_load':unapproved_rejected,
      'wall_seconds_including_oracle_and_host':time.perf_counter()-started,'cases':records,
      'native_search_not_host_selection':True,'gradients':0,'training_steps':0,'real_checkpoint_quality_evaluation':False,
      'scope':'Exact optimum only in the declared at-most81 two-coordinate raw-word candidates.'}
    body=(json.dumps(result,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    with output_path.open('xb') as stream:stream.write(body)
    print(json.dumps({k:v for k,v in result.items() if k!='cases'},sort_keys=True,indent=2))
    print('sha256='+sha256(body).hexdigest())


if __name__=='__main__':main()
