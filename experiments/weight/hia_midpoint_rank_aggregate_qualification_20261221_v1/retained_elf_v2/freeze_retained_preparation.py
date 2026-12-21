"""Metadata/AST-only freeze for the retained-ELF normal40 request."""
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat

ROOT=Path(__file__).resolve().parent
OLD=Path('/workspace/scratch/601614ff46a5/hia_midagg_qualification_v2')
R=Path('/workspace/scratch/601614ff46a5/wsp_root_v63')
KEY='wsp601614-hia-midpoint-cut-aggregate40-retained-elf-20261221-v2'

def need(ok,message):
    if not ok:raise ValueError(message)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def write(path,obj):
    raw=(json.dumps(obj,indent=2,sort_keys=True,allow_nan=False)+'\n').encode()
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    os.chmod(path,0o600);need(path.read_bytes()==raw,'metadata full readback')
    return {'bytes':len(raw),'sha256':sha(raw)}

def pin(path,role):
    original=Path(path).absolute();resolved=original.resolve(strict=True);st=resolved.stat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'single-link regular input')
    own_private=original==resolved and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o600
    raw=resolved.read_bytes()
    return {'path':str(original),'resolved':str(resolved),'role':role,'private':own_private,
            'bytes':len(raw),'sha256':sha(raw),'metadata':{'uid':st.st_uid,'gid':st.st_gid,
            'mode':stat.S_IMODE(st.st_mode),'nlink':st.st_nlink}}

def main():
    old_raw=(OLD/'driver/PROTOCOL_FROZEN.json').read_bytes()
    need(sha(old_raw)=='bb3bc3a982845c5db87d59021c4c853cc893baf8c94ddcbab8852e594c858d38','original protocol')
    old=json.loads(old_raw);p=copy.deepcopy(old)
    # Only the new preparation is normalized; originals are never chmod'ed or rewritten.
    for f in ROOT.rglob('*'):
        if f.is_file():os.chmod(f,0o600)
    inputs=[]
    for item in old['inputs']:
        now=pin(item['path'],item['role'])
        need(all(now[k]==item[k] for k in ('path','resolved','bytes','sha256','metadata')),
             'original complete source/platform identity: '+item['path'])
        if item['role'] in ('driver','source'):now['role']='retained_original_'+item['role']
        inputs.append(now)
    for sub in ('source','driver'):
        for f in sorted((ROOT/sub).glob('*.py')):
            ast.parse(f.read_bytes(),filename=str(f))
            if sub=='source' or f.name in ('case_factory.py','host_buffers.py','float_environment.py',
                    'reference_meter.py','io_support.py','process_supervision.py'):
                need(f.read_bytes()==(OLD/sub/f.name).read_bytes(),'unchanged target/reference/fixture/host source')
            inputs.append(pin(f,sub))
        need(not (ROOT/sub/'__pycache__').exists(),'no generated Python cache')
    for f in sorted((ROOT/'review').iterdir()):
        if f.is_file():inputs.append(pin(f,'review_and_delta'))
    for name in ('METHOD_RETAINED_ELF_V2_ZH.md','prepare_source_delta.py','freeze_retained_preparation.py'):
        inputs.append(pin(ROOT/name,'review_and_delta'))
    actual={}
    for f in sorted((OLD/'actual_v1').rglob('*')):
        if f.is_file():
            item=pin(f,'retained_actual_v1');actual[str(f.relative_to(OLD/'actual_v1'))]=item;inputs.append(item)
    need(len(actual)==22,'complete original22 payload and terminal set')
    for f in sorted((OLD/'CLAIM_V1').iterdir()):inputs.append(pin(f,'retained_claim_v1'))
    prior_protocol=pin(OLD/'driver/PROTOCOL_FROZEN.json','retained_protocol_v1');inputs.append(prior_protocol)
    inputs.append(pin(OLD/'driver/REQUEST_FROZEN.json','retained_request_v1'))
    for name in ('Hepta_HIA_Midpoint_Aggregate40_V1_Failed_Full_Originals_20261221.private.zip',
                 'LIBRARY_CREATE_ORIGINAL.json','LIBRARY_XATTR_READBACK.json','ARCHIVE_BYTE_REVIEW.json',
                 'FAILED_PREFIX_BYTE_REVIEW_V2.json'):
        inputs.append(pin(OLD/'failure_v1_closeout'/name,'retained_failed_archive_v1'))
    for name in ('HIA_Midpoint_Aggregate40_Root_Admission.json','HIA_Midagg40_V1_Tool_Originals.json'):
        inputs.append(pin(R/name,'retained_root_v1'))
    need(len({x['path'] for x in inputs})==len(inputs),'unique full input paths')
    libc=[x for x in inputs if x['role']=='platform' and x['resolved']==old['host']['libc']]
    need(len(libc)==1 and libc[0]['sha256']=='c66a84daaeb6dc9e981282f22685037ba36914860f749c45dff6ab4273f4ffde',
         'same original libc full bytes')
    need(sum(x['role']=='compiler' for x in inputs)==99,'retained compiler99 provenance')
    need(8 in os.sched_getaffinity(0),'same available CPU8')
    execution=ROOT/'actual_v2';claim=ROOT/'CLAIM_V2'
    need(not execution.exists() and not claim.exists(),'new unique execution and claim absent')
    prior_launch=json.loads((OLD/'actual_v1/LAUNCH_RESULT.json').read_bytes())
    limits=dict(old['worker_file_limits']);limits['REUSE_BUILD_BINDING.json']=131072
    need(len(limits)==22 and sum(limits.values())==7748608 and
         sum(limits.values())<=old['worker_output_cap']-old['terminal_reserve_bytes'],'unchanged8MiB envelope')
    entry_caps=dict(old['entry_caps'])
    for k in ('assemble','verify','emit','compile','linker_version','shared_link'):entry_caps[k]=0
    entry_caps.pop('external_helper');entry_caps['direct_exported_helper']=0;entry_caps['retained_ELF_copy']=1
    p.update(schema='hepta.midpoint-aggregate.functional40.protocol.v2',key=KEY,
       preparation_root=str(ROOT/'driver'),source_root=str(ROOT/'source'),
       execution_root=str(execution),worker_root=str(execution/'worker'),claim_root=str(claim),
       inputs=inputs,input_bytes=sum(x['bytes'] for x in inputs),
       retained_actual_files=actual,prior_key=old['key'],prior_protocol_pin=prior_protocol,
       prior_aggregate_CPU_seconds=prior_launch['aggregate_CPU_seconds'],runtime_libc_pin=libc[0],
       entry_caps=entry_caps,worker_file_limits=limits,complete_event_rows=167,
       new_compiler_package_imports=0,new_process_count_cap=1,
       native_external_imports=['abort','memset'],native_memset_calls_instrumented=False,
       memset_calls_implied_by_complete_successful_source_paths=46,
       external_helper_scope='No direct exported scalar helper calls. Standard libc memset/abort imports remain explicit runtime dependencies.')
    need(p['case_names']==old['case_names'] and p['case_statuses']==old['case_statuses'] and
         p['resource_limits']==old['resource_limits'] and p['foreign_buffer_exports']==old['foreign_buffer_exports'],
         'same40 cases, resources and target ABI extents')
    pp=write(ROOT/'driver/PROTOCOL_FROZEN.json',p)
    argv=[p['host']['timeout'],'--signal=KILL','55s',p['host']['python'],'-I','-S','-B',
          str(ROOT/'driver/launch_once.py'),str(ROOT/'driver/PROTOCOL_FROZEN.json'),pp['sha256'],str(execution)]
    request={'schema':'hepta.midagg40.normal-request.v2','key':KEY,'protocol_sha256':pp['sha256'],
             'argv':argv,'tool':'exec_command','tool_request':{'cmd':' '.join(shlex.quote(x) for x in argv),
              'workdir':'/','shell':'/bin/bash','login':False,'yield_time_ms':1000,'max_output_tokens':4000},
             'automatic_retry':False}
    rp=write(ROOT/'driver/REQUEST_FROZEN.json',request)
    ready={'schema':'hepta.midagg40.retained-elf-ready.v2','status':'FROZEN_AWAITING_ROOT_ADMISSION',
           'key':KEY,'protocol':{'path':str(ROOT/'driver/PROTOCOL_FROZEN.json'),**pp},
           'request':{'path':str(ROOT/'driver/REQUEST_FROZEN.json'),**rp},
           'input_count':len(inputs),'input_bytes':p['input_bytes'],
           'ELF':{k:actual['worker/midpoint_aggregate.so'][k] for k in ('path','bytes','sha256')},
           'prior_target_reference_factory_ELF_load':0,'new_fixture_reference_native_dispatches':0,
           'new_source_text_assembly_verify_emit_compile_link':0,
           'new_target_cap':40,'new_reference_cap':40,'cut':24,'aggregate':16,
           'claim_absent':True,'execution_absent':True,'worker_file_cap_sum':sum(limits.values()),
           'free_bytes_at_metadata_freeze':os.statvfs(ROOT).f_bavail*os.statvfs(ROOT).f_frsize,
           'preparation_Library_receipt':'Real post-freeze save; never prefilled success.'}
    write(ROOT/'READY.json',ready)
    print(json.dumps(ready,sort_keys=True))

if __name__=='__main__':main()
