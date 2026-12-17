#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare the pure HIA profile predicate in IndependentMachine to frozen Rust.

This qualification never compiles or runs a HIA native image. The original Rust
oracle output must be produced separately from the unchanged source fragments.
"""
if not __debug__:
    raise SystemExit('optimized Python disables development checks; run without -O/-OO')
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import time

NONE=(1<<64)-1
ARENA=WORKSPACE=131072
FRAME=0xffffffe0
CAPACITY=0xffffffe1
JSON_ERROR=0xffffffe2
LIMIT=0xffffffe3
DUPLICATE=0xffffffe4
FIELDS=('host','python_executable','working_directory','state_root','artifact_roots',
    'worker_sha256','backend_sha256','catalog_sha256','native_helpers_manifest',
    'native_helpers_sha256','selfhost_compiler_manifest','selfhost_compiler_sha256',
    'selfhost_delivery_profile','selfhost_execution_profile','typed_scalar_workspace_profile',
    'typed_scalar_workspace_graph_manifest','typed_scalar_workspace_graph_manifest_sha256',
    'typed_scalar_workspace_object_manifest','typed_scalar_workspace_object_manifest_sha256',
    'typed_scalar_workspace_linker_manifest','typed_scalar_workspace_linker_manifest_sha256',
    'timeout_seconds','memory_max_bytes')
HEPTA_BLOBS={
    'hepta/hia_agent_assembly.py':'2abf20d39bad748500a1a0fab462761c9cd099c1',
    'hepta/hia_program_runtime.py':'54a54bc2268877202063c9a063c7ede7f116dba7',
    'tests/hia_independent_vm.py':'8126216d641c630f984794505d1eeb30bafd44c8'}

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def git_blob(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def require(ok,message):
    if not ok:raise ValueError(message)
def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def framed(raw):return b'HWPFQ001'+struct.pack('<QQ',1,len(raw))+raw

def value_from_arena(output,node,payload):
    kind=word(output,node)
    if kind==0:return None
    if kind in (1,2):return kind==2
    at,size=word(output,node+24),word(output,node+32)
    if kind==3:return int(payload[at:at+size])
    if kind==4:return bytes(output[at:at+size]).decode('utf-8')
    values=[];mapping={};child=at
    while child!=NONE:
        row=64+72*child;value=value_from_arena(output,row,payload)
        if kind==5:values.append(value)
        else:
            ka,kn=word(output,row+40),word(output,row+48)
            mapping[bytes(output[ka:ka+kn]).decode('utf-8')]=value
        child=word(output,row+16)
    return values if kind==5 else mapping

def profile_projection(output,workspace,payload):
    # Read only the actual HIA field bindings and effective scalar defaults.
    # This is an observer, not a second profile validator or serialization owner.
    if word(workspace,32768+8)==NONE:return None
    result={}
    for i,name in enumerate(FIELDS,1):
        if i in (22,23):continue
        node=word(workspace,32768+i*8)
        if node==NONE:
            if i==5:result[name]=[]
            continue
        value=value_from_arena(output,node,payload)
        if i==15 and isinstance(value,dict):
            # Serde's externally tagged unit variant map has the same variant.
            require(len(value)==1,'unexpected typed variant binding')
            value=next(iter(value))
        result[name]=value
    result['timeout_seconds']=word(workspace,33000)
    result['memory_max_bytes']=word(workspace,33008)
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('hepta','source','composition','cases','original','original_receipt','output'):
        parser.add_argument('--'+name.replace('_','-'),type=Path,required=True)
    args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    source=args.source.read_bytes();composition=json.loads(args.composition.read_text())
    require(pin(source)==composition['source'],'HIA source identity differs')
    cases_raw=args.cases.read_bytes();cases=json.loads(cases_raw)
    original_raw=args.original.read_bytes();original_receipt=json.loads(args.original_receipt.read_text())
    require(pin(original_raw)==original_receipt['stdout'],'original result identity differs')
    require(original_receipt['exit_code']==0 and original_receipt['binary_unchanged'] and original_receipt['source_inputs_unchanged'],'original execution not closed')
    requests=''.join(json.dumps(dict(label=c['label'],payload=c['payload']),ensure_ascii=False,separators=(',',':'))+'\n' for c in cases).encode()
    require(pin(requests)==original_receipt['requests'],'original requests differ')
    original_rows=[json.loads(line) for line in original_raw.splitlines()]
    require([r['label'] for r in original_rows]==[r['label'] for r in cases],'original case ordering differs')
    original={row['label']:row['result'] for row in original_rows}
    runtime_pins={}
    for path,expected in HEPTA_BLOBS.items():
        raw=(args.hepta/path).read_bytes();require(git_blob(raw)==expected,'independent VM dependency differs: '+path)
        runtime_pins[path]={**pin(raw),'git_blob':expected}
    sys.path.insert(0,str(args.hepta.resolve()))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Owner,_View
    from tests.hia_independent_vm import IndependentMachine
    program=assemble_program(source)
    report=dict(schema='hepta.runtime.current-worker-profile.independent-equivalence.v1',
        status='RUNNING',source=pin(source),composition=pin(args.composition.read_bytes()),
        qualifier=pin(Path(__file__).read_bytes()),cases=pin(cases_raw),original=pin(original_raw),
        original_receipt=pin(args.original_receipt.read_bytes()),original_binary=original_receipt['binary'],
        hepta_inputs=runtime_pins,step_limit=8000000,heap_limit=8388608,call_limit=128,
        HIA_native_executed=False,original_runtime_loader_executed=False,
        public_route_registered=False,production_qualified=False,installer_enabled=False,
        old_stack_removal_qualified=False,results=[],failures=[])
    started=time.monotonic()
    log=(args.output/'observations.jsonl').open('x',encoding='utf-8')
    def invoke(label,wire,output=None,workspace=None,output_size=ARENA,workspace_size=WORKSPACE):
        out=bytearray([0xa5])*output_size if output is None else output
        work=bytearray([0x5a])*workspace_size if workspace is None else workspace
        before_o=bytes(out);before_w=bytes(work)
        owners=[_Owner(1,bytearray(wire)),_Owner(2,out),_Owner(3,work)]
        vm=IndependentMachine(program,8000000,8388608,None,128)
        then=time.monotonic()
        scalar=vm.invoke(vm.functions['f0'],[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])[0]
        require(bytes(owners[0].data)==wire,'readonly input changed: '+label)
        require(bytes(work[33016:])==before_w[33016:],'workspace tail changed: '+label)
        observation=dict(label=label,code=scalar,steps=vm.steps,seconds=time.monotonic()-then,
            request=pin(wire),output=pin(out),workspace=pin(work),readonly_input_unchanged=True,
            workspace_tail_unchanged=True)
        if scalar<FRAME:
            end=word(out,32)
            require(64<=end<=len(out),'invalid decoded arena extent: '+label)
            require(bytes(out[end:])==before_o[end:],'decoded arena tail changed: '+label)
            observation['arena_bytes']=end;observation['arena_tail_unchanged']=True
        return scalar,out,work,observation
    def record(observation):
        report['results'].append(observation)
        log.write(json.dumps(observation,sort_keys=True)+'\n');log.flush()
    def snapshot_failure(label,wire,out,work):
        target=args.output/'failure-buffers'/label;target.mkdir(parents=True,exist_ok=True)
        (target/'request.bin').write_bytes(wire);(target/'output.bin').write_bytes(out);(target/'workspace.bin').write_bytes(work)
    try:
        for index,case in enumerate(cases):
            payload=case['payload'].encode();wire=framed(payload)
            code,out,work,observation=invoke(case['label'],wire)
            ref=original[case['label']];observation['original_code']=ref['code'];observation['kind']=case['kind']
            if case['kind']=='semantic':
                same=code==ref['code']
                observation['exact_predicate_code_equal']=same
                if same and ref['phase']=='validate':
                    projection=profile_projection(out,work,payload)
                    observation['field_projection_equal']=projection==ref.get('profile')
                    same=same and observation['field_projection_equal']
            else:
                same=code in (JSON_ERROR,DUPLICATE,LIMIT) and ref['accepted'] is False
                observation['strict_json_guard_not_predicate_result']=True
            observation['passed']=same;record(observation)
            if not same:
                report['failures'].append(case['label']);snapshot_failure(case['label'],wire,out,work)
            if (index+1)%100==0:print(json.dumps({'completed':index+1,'failures':len(report['failures'])}),flush=True)
        by_label={row['label']:row for row in cases}
        reused_o=bytearray([0xa5])*ARENA;reused_w=bytearray([0x5a])*WORKSPACE
        for index,label in enumerate(('base-defaults','typed-mask-127','execution-combination-1-1','disabled','required-type-host-1','base-defaults','typed-enum-0','disabled-no-host','base-defaults')):
            case=by_label[label];payload=case['payload'].encode();wire=framed(payload)
            code,reused_o,reused_w,observation=invoke('reuse-'+str(index)+'-'+label,wire,reused_o,reused_w)
            ref=original[label];same=code==ref['code']
            if same and ref['phase']=='validate':same=profile_projection(reused_o,reused_w,payload)==ref.get('profile')
            observation.update(kind='reused-buffer',passed=same,original_code=ref['code'])
            record(observation)
            if not same:
                report['failures'].append(observation['label']);snapshot_failure(observation['label'],wire,reused_o,reused_w)
        base_payload=by_label['base-defaults']['payload'].encode();valid=framed(base_payload)
        guard_cases=[('frame-short',b'',FRAME,ARENA,WORKSPACE),
            ('frame-magic',b'X'+valid[1:],FRAME,ARENA,WORKSPACE),
            ('frame-version',valid[:8]+struct.pack('<Q',2)+valid[16:],FRAME,ARENA,WORKSPACE),
            ('frame-length',valid[:16]+struct.pack('<Q',len(base_payload)+1)+valid[24:],FRAME,ARENA,WORKSPACE),
            ('frame-json-maximum',framed(base_payload+b' '*(65537-len(base_payload))),FRAME,ARENA,WORKSPACE),
            ('capacity-output-short',valid,CAPACITY,ARENA-1,WORKSPACE),
            ('capacity-output-long',valid,CAPACITY,ARENA+1,WORKSPACE),
            ('capacity-workspace-short',valid,CAPACITY,ARENA,WORKSPACE-1),
            ('capacity-workspace-long',valid,CAPACITY,ARENA,WORKSPACE+1),
            ('utf8-invalid',framed(base_payload.replace(b'/usr/bin/python3',b'/usr/\xff')),JSON_ERROR,ARENA,WORKSPACE),
            ('unknown-root-key',framed(b'{"profile":null,"host_policy":null,"x":null}'),FRAME,ARENA,WORKSPACE),
            ('missing-host-policy',framed(b'{"profile":null}'),FRAME,ARENA,WORKSPACE)]
        for label,wire,expected,on,wn in guard_cases:
            code,out,work,observation=invoke(label,wire,output_size=on,workspace_size=wn)
            same=code==expected;observation.update(kind='private-abi-guard',expected_code=expected,passed=same)
            record(observation)
            if not same:report['failures'].append(label);snapshot_failure(label,wire,out,work)
        report['status']='PASS' if not report['failures'] else 'FAIL'
    except Exception as error:
        report['status']='ERROR';report['exception']=repr(error)
        raise
    finally:
        log.close();report['seconds']=time.monotonic()-started
        report['invocations']=len(report['results'])
        report['semantic_comparisons']=sum(row.get('kind')=='semantic' for row in report['results'])
        report['strict_json_guard_cases']=sum(row.get('kind')=='json_guard' for row in report['results'])
        report['reused_buffer_cases']=sum(row.get('kind')=='reused-buffer' for row in report['results'])
        report['private_abi_guard_cases']=sum(row.get('kind')=='private-abi-guard' for row in report['results'])
        (args.output/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        print(json.dumps({k:v for k,v in report.items() if k not in ('results','hepta_inputs')},sort_keys=True),flush=True)
    require(report['status']=='PASS','profile comparison failed')

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
