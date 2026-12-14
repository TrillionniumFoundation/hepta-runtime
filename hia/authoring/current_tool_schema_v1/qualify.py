#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare all current schema data predicates to original Rust and native buffers."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

CATALOG='ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29'
PROBE={'bytes':6809,'sha256':'e73687ae27043645847082b2141e77c9b314f5de4be98c7cf0dc80be7d125c78'}
TOOLS=('hia_describe','hia_artifact','hia_read','hia_context','hia_inspect','hia_candidate','hia_verify','hia_emit','hia_evaluate','hia_adopt','hia_rollback')
OBSERVER_PINS={
 'hepta/hia_agent_assembly.py':{'bytes':20612,'sha256':'507f6f2e8f79167bf2cf38254d75753d2e700db34519623620f830afe58ea2ab'},
 'hepta/hia_program_runtime.py':{'bytes':52550,'sha256':'639eb998926598a5af1268098667c419591c3b5da983f008d30e6f9c01f226ca'},
 'tests/hia_independent_vm.py':{'bytes':331,'sha256':'f51700bc8bb36f3eaacc1fdb092c19d9db2d498342e8fbd4f73f6b5b416cb3cb'}}
def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def require(ok,message):
    if not ok:raise ValueError(message)


def node_bound(raw):
    count=0
    quoted=False
    escaped=False
    for unit in raw:
        if quoted:
            if escaped:escaped=False
            elif unit==92:escaped=True
            elif unit==34:quoted=False
        else:
            if unit==34:quoted=True;count+=1
            elif unit not in (32,9,10,13):count+=1
        if count>=262144:return 262144
    return max(1,count)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('hepta','build','requests','original','original_receipt','probe','output'):
        p.add_argument('--'+name.replace('_','-'),type=Path,required=True)
    a=p.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode,'isolated Python required')
    captured={}
    def read(path):
        path=path.resolve(strict=True);raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,'input changed: '+str(path))
        captured[path]=raw
        return raw
    read(Path(__file__))
    require(pin(read(a.probe))==PROBE,'native observer differs')
    for name,identity in OBSERVER_PINS.items():
        require(pin(read(a.hepta/name))==identity,'VM input differs: '+name)
    build=json.loads(read(a.build))
    require(build['status']=='BUILD_ONLY','complete native build absent')
    reference=json.loads(read(a.original_receipt))
    require(reference['status']=='PASS' and reference['binary_unchanged'],'original Rust run absent')
    request_raw,original_raw=read(a.requests),read(a.original)
    require(pin(request_raw)==reference['requests'] and pin(original_raw)==reference['stdout'],'corpus identity differs')
    requests=[json.loads(line) for line in request_raw.splitlines()]
    originals=[json.loads(line) for line in original_raw.splitlines()]
    require(len(requests)==len(originals)==914,'full corpus differs')
    require([x['label'] for x in requests]==[x['label'] for x in originals],'original ordering differs')
    sys.path.insert(0,str(a.hepta.resolve()))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Owner,_View
    from tests.hia_independent_vm import IndependentMachine
    programs={}
    for profile,member in build['members'].items():
        raw=read(Path(member['source']))
        require(pin(raw)==member['source_identity'],'HIA source differs')
        require(pin(read(Path(member['image'])))==member['image_identity'],'native image differs')
        receipt=member['receipt']
        require(receipt['status']=='returned' and receipt['abi_status']==0 and receipt['source_unchanged'] and receipt['forbidden_compiler_modules_loaded']==[],'native build unqualified')
        programs[profile]=assemble_program(raw)
    a.output.mkdir(parents=True,exist_ok=False);a.output=a.output.resolve()
    report=dict(schema='hepta.runtime.current-tool-schema.native-original-equivalence.v1',status='RUNNING',
        native_calls=0,independent_vm_calls=0,observations=[],comparisons=[],failures=[],
        original_corpus=914,original_rust=pin(original_raw),original_requests=pin(request_raw),
        original_receipt=pin(read(a.original_receipt)),build=pin(read(a.build)),compiler_development_only=True,
        original_error_text_qualified=False,original_json_deserializer_complete=False,
        public_route_registered=False,production_qualified=False,old_stack_removal_qualified=False,
        complete_transitive_dependency_seal=False,same_physical_native_buffers_claimed=False,
        native_vm_complete_buffers_compared=True,independent_vm_step_limit=256000000,prior_development_vm_step_limit=64000000,
        native_observer_cpu_limit_seconds=10,development_python_dispatch_retained=True,
        verification_composition='conjunction of exact base, conditional then and conditional else',
        conservative_lexical_node_bound=True,existing_native_output_cap=1048576)
    log=(a.output/'observations.jsonl').open('x');started=time.monotonic()
    def observe(profile,role,raw,label,category,capacity=None,workspace_size=None,
                initial_output=None,initial_workspace=None,invalid_catalog=False):
        if capacity is None:
            # The unchanged preflight uses this output as its duplicate-key table.
            # Reserve the table implied by raw byte length before parsing.
            key_bound=min(node_bound(raw),(len(raw)>>2)+1)
            slots=2
            while slots<key_bound*2:slots*=2
            capacity=max(8192,slots*8)
        if workspace_size is None:workspace_size=max(131072,len(raw)*2+16384)
        require(capacity<=1<<20 and workspace_size<=16<<20,'existing native observer buffer cap exceeded: '+label)
        output=bytes([0xa5])*capacity if initial_output is None else initial_output
        workspace=bytearray([0x5a])*workspace_size if initial_workspace is None else bytearray(initial_workspace)
        if len(workspace)>=72:
            struct.pack_into('<Q',workspace,0,role);workspace[8:72]=CATALOG.encode()
            if invalid_catalog:workspace[8]^=1
        before_workspace=bytes(workspace)
        folder=a.output/('call-'+str(report['independent_vm_calls']).zfill(4));folder.mkdir()
        for name,data in [('input.bin',raw),('output-initial.bin',output),('workspace-initial.bin',before_workspace)]:
            (folder/name).write_bytes(data)
        owners=[_Owner(1,bytearray(raw)),_Owner(2,bytearray(output)),_Owner(3,workspace)]
        vm=IndependentMachine(programs[profile],256000000,8<<20,None,128)
        report['independent_vm_calls']+=1
        returned=vm.invoke(vm.functions['f0'],[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])[0]
        vo,vw=bytes(owners[1].data),bytes(owners[2].data)
        (folder/'vm-output.bin').write_bytes(vo);(folder/'vm-workspace.bin').write_bytes(vw)
        require(bytes(owners[0].data)==raw,'readonly data changed: '+label)
        member=build['members'][profile]
        query=dict(format='flat-x86-64-continuation-v1',source=str(folder/'input.bin'),source_sha256=pin(raw)['sha256'],
            image=member['image'],image_sha256=member['image_identity']['sha256'],capacity=len(output),workspace_size=len(before_workspace),
            output_initial=str(folder/'output-initial.bin'),output_initial_sha256=pin(output)['sha256'],
            workspace_initial=str(folder/'workspace-initial.bin'),workspace_initial_sha256=pin(before_workspace)['sha256'],
            output=str(folder/'output.bin'),workspace=str(folder/'workspace.bin'))
        (folder/'request.json').write_text(json.dumps(query,sort_keys=True,indent=2)+'\n')
        r=subprocess.run([sys.executable,'-I','-B',str(a.probe),str(folder/'request.json')],capture_output=True,timeout=20)
        (folder/'stdout').write_bytes(r.stdout);(folder/'stderr').write_bytes(r.stderr)
        require(r.returncode==0 and not r.stderr,'native observer failed: '+label)
        receipt=json.loads(r.stdout)
        no,nw=(folder/'output.bin').read_bytes(),(folder/'workspace.bin').read_bytes()
        if returned in (0,1):require(struct.unpack_from('<Q',nw,8)[0]<=node_bound(raw),'decoded node count exceeds conservative lexical bound: '+label)
        require(receipt['core_u32']==returned and no==vo and nw==vw,'complete native/VM difference: '+label)
        require(receipt['source_unchanged'] and receipt['explicit_initial_buffers_verified'] and receipt['forbidden_compiler_modules_loaded']==[],'native owner observation differs')
        require(receipt['artifact_sha256']==member['image_identity']['sha256'] and receipt['runner_sha256']==PROBE['sha256'],'native identity differs')
        item=dict(label=label,category=category,profile=profile,role=role,code=returned,input=pin(raw),
            initial_output=pin(output),initial_workspace=pin(before_workspace),output=pin(no),workspace=pin(nw),
            native_receipt=pin(r.stdout),vm_steps=vm.steps,complete_native_vm_buffers_equal=True,readonly_input_unchanged=True)
        report['native_calls']+=1;report['observations'].append(item)
        log.write(json.dumps(item,sort_keys=True)+'\n');log.flush()
        if report['native_calls']%50==0:print(json.dumps({'native_calls':report['native_calls'],'last':label}),flush=True)
        return returned,no,nw
    try:
        for request,row in zip(requests,originals):
            role=TOOLS.index(request['tool'])+1
            if request['direction']=='input':profiles=['input_io' if role<=5 else 'input_control']
            elif role==7:profiles=['verify_base','verify_typed','verify_legacy']
            else:profiles=['emit' if role==8 else 'response']
            codes=[];measured=None
            for profile in profiles:
                code,out,work=observe(profile,role,request['json'].encode(),request['label'],request['category'])
                codes.append(code)
                if profile.startswith('input_') and code==0:measured=struct.unpack_from('<Q',out,120)[0]
            original=row['result']
            guard=request['category']=='strict-json-guard'
            if guard:
                require(all(code>=4294967292 for code in codes),'private strict JSON rejection differs: '+request['label'])
            else:
                require(all(code==0 for code in codes)==original['accepted'],'original predicate differs: '+request['label']+' codes='+repr(codes)+' reference='+repr(original))
                if original['phase']=='schema':require(all(code in (0,1) for code in codes),'resource refusal inside comparison domain')
                if original['accepted'] and request['direction']=='input':
                    require(measured==len(original['canonical'].encode()),'original serialized byte count differs: '+request['label']+' measured='+str(measured))
            report['comparisons'].append(dict(label=request['label'],tool=request['tool'],direction=request['direction'],
                category=request['category'],codes=codes,original_accepted=original['accepted'],original_phase=original['phase'],
                original_predicate_compared=not guard and original['phase']=='schema',serialized_input_bytes=measured,
                strict_json_refusal_only=guard,passed=True))
        lexical=[json.dumps([text],ensure_ascii=True,separators=(',',':')).encode()
            for text in ('','"','\\','\\"','\\\\','\\\\"')]
        lexical += [b'[]',b'[{}]',b'["\\u0022"]',b'[{"\\u0061":"\\u0022"}]']
        for index,raw in enumerate(lexical):
            code,_,_=observe('input_io',1,raw,'lexical-bound-'+str(index),'private-lexical-bound')
            require(code==1,'valid JSON array must reach the object schema refusal')
        baseline=requests[0]['json'].encode()
        for label,role,cap,size,bad in [('bad-role-zero',0,8192,131072,False),('bad-role-twelve',12,8192,131072,False),
            ('wrong-profile-role',6,8192,131072,False),('bad-catalog',1,8192,131072,True),
            ('short-output',1,127,131072,False),('short-workspace',1,8192,8319,False)]:
            code,_,_=observe('input_io',role,baseline,label,'private-abi',capacity=cap,workspace_size=size,invalid_catalog=bad)
            require(code==4294967293,'private ABI guard differs: '+label)
        output=bytes([0xa5])*8192;workspace=bytes([0x5a])*131072
        for index in (0,1,0):
            request,row=requests[index],originals[index]
            code,output,workspace=observe('input_io',1,request['json'].encode(),'restored-'+str(report['native_calls']),
                'restored-buffers',initial_output=output,initial_workspace=workspace)
            require((code==0)==row['result']['accepted'],'restored buffer predicate differs')
        for path,raw in captured.items():require(path.read_bytes()==raw,'captured source changed: '+str(path))
        report['status']='PASS'
    except Exception as error:
        report['status']='FAIL';report['failures'].append(repr(error));raise
    finally:
        log.close();report['seconds']=time.monotonic()-started
        report['captured_files']={str(path):pin(raw) for path,raw in captured.items()}
        report['native_calls_by_profile']={name:sum(x['profile']==name for x in report['observations']) for name in programs}
        report['original_schema_comparisons']=sum(x['original_predicate_compared'] for x in report['comparisons'])
        (a.output/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        print(json.dumps({k:report[k] for k in ('status','native_calls','independent_vm_calls','original_schema_comparisons','failures','seconds')}),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
