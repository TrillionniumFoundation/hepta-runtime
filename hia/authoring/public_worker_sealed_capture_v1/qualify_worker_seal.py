#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare HIA capture with the original Python function at real kernel boundaries."""
if not __debug__:
    raise SystemExit('optimized Python disables qualification; use -I -B')
import argparse
import collections
import ctypes
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import struct
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from native_observer import PIN,Q,U64,WORKSPACE,traced_call,wire

def require(value,message):
    if not value:raise AssertionError(message)

def check_native(result,request):
    require(result['prefix_canaries_unchanged'] and result['trailing_guard_pages']
            and result['owned_child_exit_observed'],'native extent/child custody missing')
    events=result['events'];code=result['code'];words=result['words']
    require(all(e['number']==62 and e['args'][0]==result['owned_child_pid']
                and e['args'][1]==signal.SIGSTOP for e in result['non_descriptor_events']),
            ('native made a syscall outside its fixed ABI',result['non_descriptor_events']))
    if code==5:
        require(not events and not result['caller_events'],'bad extents entered the kernel')
        return
    require(words[:2]==[0,code] and words[3]==len(events),'native terminal/count differs')
    role=struct.unpack_from('<Q',request,16)[0] if len(request)>=64 else None
    raw=request[64:];acquired=None;closes=0;written=0;sealed=False;read_successes=0
    for event in events:
        name,args,number=event['operation'],event['args'],event['number']
        if name=='create':
            wanted=b'hepta-selected-worker-entry' if role==1 else b'hepta-selected-worker-stdin'
            require(number==319 and args[1]==3 and event['name_hex']==wanted.hex(),
                    'memfd creation name/flags differ')
            if event['result']>=0:
                require(acquired is None and event['result']==event['kernel_result'],'created fd not original')
                acquired=event['result']
        else:
            require(acquired is not None and args[0]==acquired and closes==0,
                    'native operation touched an unowned or closed descriptor')
            if name=='mode':require(number==91 and args[1]==(0o500 if role==1 else 0o400),'capture mode differs')
            elif name=='write':
                require(number==1 and not sealed and args[2]==len(raw)-written
                        and event['requested_bytes']==PIN(raw[written:]),'write lost original remaining bytes')
                if event['kernel_result']>=0:written+=event['kernel_result']
            elif name=='add-seals':
                require(number==72 and args[1:3]==[1033,15] and written==len(raw),
                        'seals requested before complete original bytes')
                if event['kernel_result']==0:sealed=True
            elif name=='get-seals':require(number==72 and args[1:3]==[1034,0] and sealed,'seal observation differs')
            elif name=='pread':
                require(number==17 and args[2]==len(raw)+1 and args[3]==0 and sealed,'readback extent/origin differs')
                if event['result']>=0:read_successes+=1
            elif name=='seek':require(number==8 and args[1:3]==[0,0] and sealed,'final cursor origin differs')
            elif name=='close':
                require(number==3 and event['kernel_result']==0 and event['fd_absent_after_kernel_close'],
                        'actual owned fd did not close')
                closes+=1
            else:raise AssertionError(('unexpected native syscall',event))
    require(read_successes<=1,'short readback was filled with another completed read')
    live=result['live_acquired_fd_at_return']
    caller_close=[e for e in result['caller_events'] if e['operation']=='close']
    if code==0:
        require(acquired is not None and closes==0 and words[4]==acquired and words[7]==255
                and words[2]==words[6]==0 and words[5]==len(raw),'successful ownership transfer differs')
        require(live is not None and stat.S_ISREG(live['mode'])
                and stat.S_IMODE(live['mode'])==(0o500 if role==1 else 0o400)
                and live['flags']&os.O_CLOEXEC and live['seals']==15
                and live['position']==0 and live['raw']==PIN(raw),'returned descriptor is not exact and sealed')
        require(len(caller_close)==1 and caller_close[0]['result']==0
                and caller_close[0]['fd_absent_after_kernel_close'],'caller did not close transferred fd')
        require(len(result['mutation_refusals'])==(4 if raw else 3)
                and all(e['errno']==1 for e in result['mutation_refusals']),
                'actual kernel did not refuse immutable inode writes')
    else:
        require(words[4]==U64 and live is None and not result['caller_events'],
                'failure leaked a transferred descriptor')
        require(closes==(1 if acquired is not None else 0),'failure close count differs')

def signature(result):
    rows=[]
    for e in result['events']:
        op=e['operation'];a=e['args'];item={'operation':op,'result':e['result'],'kernel_result':e['kernel_result']}
        if op=='create':
            item.update(name=e['name_hex'],flags=a[1])
            if item['result']>=0:item['result']=item['kernel_result']='OWNED_FD'
        elif op=='mode':item['mode']=a[1]
        elif op=='write':item.update(count=a[2],bytes=e['requested_bytes'])
        elif op in ('add-seals','get-seals'):item.update(command=a[1],argument=a[2])
        elif op=='pread':
            item.update(count=a[2],offset=a[3])
            if e['result']>=0:item.update(kernel_bytes=e['kernel_bytes'],observed_bytes=e['observed_bytes'])
        elif op=='seek':item.update(offset=a[1],whence=a[2])
        elif op=='close':item['fd_absent']=e['fd_absent_after_kernel_close']
        for field in ('injected_errno','injected_result','injected_write_capacity','injected_read_capacity','kernel_call_skipped'):
            if field in e:item[field]=e[field]
        rows.append(item)
    return rows

def cases():
    rows=[]
    def add(name,raw=b'\x00binary\xff\x00capture\n'*32,role=1,code=0,compare=True,kind='original-kernel-comparison',**options):
        rows.append({'name':name,'request':wire(raw,role),'code':code,'compare':compare,'kind':kind,'options':options})
    for role,sizes in ((1,(0,1,255,256,4095,4096,1048576)),(2,(0,1,511,512,524287,524288))):
        for size in sizes:add('role-'+str(role)+'-bytes-'+str(size),(bytes(range(256))*((size+255)//256))[:size],role)
    for role in (1,2):
        add('short-write-role-'+str(role),role=role,short_writes=(1,))
        add('three-short-writes-role-'+str(role),role=role,short_writes=(1,7,127))
        add('zero-write-role-'+str(role),role=role,code=4,short_writes=(0,))
        for op,error in (('create',24),('mode',1),('write',28),('add-seals',16),('get-seals',9),('pread',5),('seek',22)):
            add(op+'-error-role-'+str(role),role=role,code=3,injections=((op,error),))
            add(op+'-eintr-role-'+str(role),role=role,code=3 if op in ('create','seek') else 0,injections=((op,4),))
        for amount in (0,7):add('short-read-'+str(amount)+'-role-'+str(role),role=role,code=6,short_read=amount)
        add('wrong-seals-role-'+str(role),role=role,code=6,override=('get-seals',7))
        add('extra-seals-role-'+str(role),role=role,code=6,override=('get-seals',31))
        add('corrupt-readback-role-'+str(role),role=role,code=6,corrupt_read=True)
        add('corrupt-last-readback-role-'+str(role),role=role,code=6,corrupt_read=-1)
        add('wrong-cursor-role-'+str(role),role=role,code=7,override=('seek',1))
        for error in (4,5):
            add('close-error-'+str(error)+'-masks-write-role-'+str(role),role=role,code=3,
                short_writes=(0,),injections=(('close',error),))
        add('close-error-masks-os-error-role-'+str(role),role=role,code=3,
            injections=(('write',5),('close',9)))
    for op in ('create','mode','write','add-seals','get-seals','pread','seek'):
        for region in ('header','raw'):
            add('source-'+region+'-after-'+op,code=8,compare=False,kind='immutable-borrow-guard',corrupt_source=(op,region))
    original=wire(b'frame')
    mutations=[('magic',0,ord('X')),('version',8,2),('role-zero',16,0),('role-three',16,3),
               ('declared-length',24,4),('reserved',32,1),('reserved-last',63,1)]
    for name,at,value in mutations:
        changed=bytearray(original);changed[at]=value
        rows.append({'name':'frame-'+name,'request':bytes(changed),'code':2,'compare':False,'kind':'frame-refusal','options':{}})
    rows.append({'name':'stdin-original-bound-plus-one','request':wire(bytes(524289),2),'code':2,'compare':False,'kind':'frame-refusal','options':{}})
    for name,request,options in (
        ('empty-source',b'',{}),('short-source',bytes(63),{}),('long-source',bytes(1048641),{}),
        ('empty-output',original,{'output_size':0}),('short-output',original,{'output_size':63}),
        ('long-output',original,{'output_size':65}),('empty-workspace',original,{'workspace_size':0}),
        ('short-workspace',original,{'workspace_size':WORKSPACE-1}),('long-workspace',original,{'workspace_size':WORKSPACE+1})):
        rows.append({'name':name,'request':request,'code':5,'compare':False,'kind':'extent-refusal','options':options})
    add('impossible-write-count',code=9,compare=False,kind='kernel-abi-refusal',override=('write',1048577))
    add('maximum-image-last-readback-byte',bytes(range(256))*4096,code=6,corrupt_read=-1)
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();require(sys.flags.isolated and sys.dont_write_bytecode,'isolated -I -B required')
    args.build=args.build.resolve(strict=True);args.output.mkdir(parents=True,exist_ok=False)
    args.output=args.output.resolve(strict=True);captured={}
    def read(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,'captured input changed')
        captured[path]=raw;return raw
    read(Path(__file__));read(HERE/'native_observer.py')
    build_raw=read(args.build/'BUILD.json');build=json.loads(build_raw)
    require(build['schema']=='hepta.runtime.worker-sealed-capture.native-build.v1'
            and build['status']=='PASS' and not build['production_qualified'],'wrong build domain')
    for path,pin in build['captured_inputs'].items():require(PIN(read(path))==pin,'actual build input differs')
    require(PIN(read(build['owner_path']))==build['owner'],'physical native owner changed')
    composition=json.loads(read(args.build/'generated/composition.json'))
    references=[path for path,pin in build['captured_inputs'].items() if pin==composition['reference']]
    require(len(references)==1,'ambiguous original current helper')
    scope={'__name__':'original_current_worker_entry'}
    exec(compile(read(references[0]),'<original-current-worker-entry>','exec',dont_inherit=True),scope)
    original=scope['_hr_seal']
    library=ctypes.CDLL(build['owner_path']);owner=library.worker_seal_owner
    owner.argtypes=[ctypes.c_void_p,ctypes.c_size_t]*3;owner.restype=ctypes.c_uint32
    plan=cases();require(len({row['name'] for row in plan})==len(plan),'duplicate case identity')
    retained=[]
    for case in plan:
        request=case['request'];options=case['options']
        native=traced_call(owner,request,**options)
        require(native['code']==case['code'],(case['name'],'native result differs',native))
        check_native(native,request)
        row={'case':case['name'],'kind':case['kind'],'request':PIN(request),'native':native,'status':'PASS'}
        if case['compare']:
            prior=traced_call(None,request,original=original,**options)
            require(prior['code']==native['code'],(case['name'],'original outcome differs',prior,native))
            require(signature(prior)==signature(native),(case['name'],'original actual syscall trace differs',signature(prior),signature(native)))
            if native['code']==3:
                require(prior['original_error']['errno']==native['words'][2],(case['name'],'original errno precedence differs'))
            if native['code']==0:
                old=prior['live_acquired_fd_at_return'];new=native['live_acquired_fd_at_return']
                require(old is not None and new is not None and all(old[k]==new[k] for k in ('mode','uid','nlink','size','position','flags','seals','raw')),
                        (case['name'],'original sealed inode state differs'))
            else:require(prior['live_acquired_fd_at_return'] is None,'original reference unexpectedly leaked an fd')
            row['original']=prior
        retained.append(row)
        with (args.output/'cases.jsonl').open('a') as stream:
            stream.write(json.dumps(row,sort_keys=True)+'\n');stream.flush()
        print(json.dumps({'case':case['name'],'status':'PASS','comparison':case['compare']},sort_keys=True),flush=True)
    for path,raw in captured.items():require(path.read_bytes()==raw,'terminal source changed')
    report={'schema':'hepta.runtime.worker-sealed-capture.qualification.v1','status':'PASS','cases':len(retained),
        'case_kinds':dict(collections.Counter(r['kind'] for r in retained)),
        'original_reference_comparisons':sum('original' in r for r in retained),
        'source':build['source'],'policy':build['policy'],'owner':build['owner'],
        'reference':composition['reference'],'selected_original_function':composition['selected_original_functions'],
        'build':PIN(build_raw),'observations':PIN((args.output/'cases.jsonl').read_bytes()),
        'returned_fds_observed_live':sum(r['native']['code']==0 for r in retained),
        'actual_error_path_closes':sum(e['operation']=='close' and e['kernel_result']==0 for r in retained for e in r['native']['events']),
        'actual_immutable_mutation_refusals':sum(len(r['native']['mutation_refusals']) for r in retained),
        'python_reference_version':sys.version,'python_close_exception_precedence_preserved':True,
        'compiler_budgets':build['compiler_budgets'],'native_observation_timeout_seconds':20,
        'captured_inputs':{str(path):PIN(raw) for path,raw in captured.items()},
        'terminal_inputs_rechecked':True,'one_completed_readback_maximum':True,
        'successful_fd_transferred_to_caller':True,'semantic_python_fallback':False,
        'independent_vm_qualified':False,'public_route_registered':False,
        'whole_worker_qualified':False,'ubuntu24_worker_exec_qualified':False,
        'production_qualified':False,'old_stack_removal_allowed':False}
    (args.output/'QUALIFICATION.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','cases','original_reference_comparisons',
        'returned_fds_observed_live','actual_error_path_closes','actual_immutable_mutation_refusals')},sort_keys=True),flush=True)

if __name__=='__main__':main()
