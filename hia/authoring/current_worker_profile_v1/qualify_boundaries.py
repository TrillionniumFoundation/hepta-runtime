#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise the private JSON/ABI boundary in the independent HIA machine only."""
if not __debug__:
    raise SystemExit('run without -O/-OO')
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import time

HERE=Path(__file__).resolve().parent
FRAME=0xffffffe0
JSON_ERROR=0xffffffe2
LIMIT=0xffffffe3
PIN=lambda raw:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def require(ok,message):
    if not ok:raise ValueError(message)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('hepta','source','composition','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=False)
    sys.path.insert(0,str(HERE))
    import corpus,qualify_profile
    raw=args.source.read_bytes();proof=json.loads(args.composition.read_text())
    require(PIN(raw)==proof['source'],'source differs')
    dependencies={}
    for name,expected in qualify_profile.HEPTA_BLOBS.items():
        data=(args.hepta/name).read_bytes()
        require(qualify_profile.git_blob(data)==expected,'independent dependency differs')
        dependencies[name]=PIN(data)
    sys.path.insert(0,str(args.hepta.resolve()))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Owner,_View
    from tests.hia_independent_vm import IndependentMachine
    program=assemble_program(raw)
    tests=[]
    def add(name,payload,wanted):tests.append((name,payload,wanted))
    for depth,leaf,expected in ((64,b'0',FRAME),(65,b'0',LIMIT),(65,b'',FRAME),(66,b'',LIMIT)):
        add('depth-'+str(depth)+'-'+('scalar' if leaf else 'empty'),b'['*depth+leaf+b']'*depth,expected)
    for n,expected in ((511,FRAME),(512,LIMIT)):
        add('node-array-'+str(n+1),b'['+b','.join([b'0']*n)+b']',expected)
    for n,expected in ((498,0),(499,LIMIT)):
        policy={**corpus.host(),'allowed_read_path_prefixes':['/']*n}
        value=dict(profile=None,host_policy=policy)
        def nodes(v):return 1+sum(nodes(x) for x in (v.values() if isinstance(v,dict) else v)) if isinstance(v,(dict,list)) else 1
        require(nodes(value)==n+14,'node-boundary fixture differs')
        add('valid-frame-nodes-'+str(n+14),corpus.encode(value).encode(),expected)
    valid=corpus.encode(dict(profile=corpus.base(),host_policy=corpus.host())).encode()
    for label,bad in (('lone-low-surrogate',b'\\udc00'),('double-high-surrogate',b'\\ud800\\ud800'),
        ('overlong',b'\xc0\xaf'),('beyond-max-scalar',b'\xf4\x90\x80\x80'),
        ('truncated-multibyte',b'\xe2\x82')):
        add('unicode-'+label,valid.replace(b'/usr/bin/python3',b'/usr/'+bad),JSON_ERROR)
    add('unicode-max-scalar',valid.replace(b'/usr/bin/python3',b'/usr/'+chr(0x10ffff).encode()),0)
    for label,policy in (('host-empty',{}),('host-array',[]),('host-string','fixture-host'),
        ('host-null-cap',{**corpus.host(),'allow_execute':None}),
        ('host-number-cap',{**corpus.host(),'allow_write':1}),
        ('host-unknown-key',{**corpus.host(),'other':None}),
        ('host-invalid-platform',{**corpus.host(),'platform':'windows'}),
        ('host-policy-scalar',{**corpus.host(),'protected_path_prefixes':'/secret'})):
        add(label,corpus.encode(dict(profile=None,host_policy=policy)).encode(),FRAME)
    rows=[];started=time.monotonic()
    for label,payload,expected in tests:
        wire=qualify_profile.framed(payload)
        owners=[_Owner(1,bytearray(wire)),_Owner(2,bytearray([0xa5])*131072),_Owner(3,bytearray([0x5a])*131072)]
        machine=IndependentMachine(program,8000000,8388608,None,128)
        code=machine.invoke(machine.functions['f0'],[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])[0]
        unchanged=bytes(owners[0].data)==wire
        rows.append(dict(label=label,code=code,expected_code=expected,passed=code==expected and unchanged,
            steps=machine.steps,request=PIN(wire),output=PIN(owners[1].data),workspace=PIN(owners[2].data),readonly_input_unchanged=unchanged))
        (args.output/(label+'.request.bin')).write_bytes(wire)
    report=dict(schema='hepta.runtime.current-worker-profile.private-boundaries.v1',
        status='PASS' if all(r['passed'] for r in rows) else 'FAIL',source=PIN(raw),
        qualifier=PIN(Path(__file__).read_bytes()),corpus=PIN((HERE/'corpus.py').read_bytes()),
        helpers=PIN((HERE/'qualify_profile.py').read_bytes()),hepta_inputs=dependencies,
        invocations=len(rows),observations=rows,seconds=time.monotonic()-started,
        step_limit=8000000,heap_limit=8388608,call_limit=128,
        scope='private bounded parser/ABI controls; not original Rust predicate comparisons',
        HIA_native_executed=False,original_predicate_executed=False,public_route_registered=False,
        production_qualified=False,old_stack_removal_qualified=False)
    (args.output/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=report['status'],invocations=len(rows),failures=[x['label'] for x in rows if not x['passed']]),sort_keys=True),flush=True)
    require(report['status']=='PASS','private boundary checks failed')

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
