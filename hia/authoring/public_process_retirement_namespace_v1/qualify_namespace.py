#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify native HIA directory policy with real owned fixtures and kernel traces."""
if not __debug__:
    raise SystemExit('optimized Python disables qualification checks; run without -O/-OO')
import argparse
import ctypes
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from native_observer import PIN,require
from qualification_cases import qualify_real,qualify_boundaries,qualify_parser,qualify_kernel_errors

def native_checks(result, fixture):
    require(result['trailing_guard_pages'] and result['prefix_canaries_unchanged'],
            'native buffer boundary observations missing')
    if result['code']==5:
        require(result['events']==[],'invalid capacities issued syscalls')
        return
    words=result['words']
    events=result['events']
    require(words[:2]==[0,result['code']] and words[3]==len(events),'terminal/call count differs')
    owned=None
    closed=0
    for event in events:
        number,args=event['number'],event['args']
        if number==257:
            require(owned is None and args[0]==fixture.request_fd and args[2]==720896
                    and args[3]==0 and event['path_hex']=='2e','independent stream open differs')
            if event['result']>=0:
                owned=event['result']
                require(owned!=fixture.request_fd,'owner reused caller file description')
        elif number==217:
            require(owned is not None and args[0]==owned and args[2]==4096 and closed==0,
                    'getdents targeted wrong descriptor/extent')
        elif number==3:
            require(owned is not None and args[0]==owned and closed==0,'close targeted caller/unowned fd')
            closed+=1
            require(event['kernel_result']==0 and event['fd_absent_after_kernel_close'],
                    'actual owned stream was not closed')
        else:raise AssertionError(('native owner issued extra syscall',event))
    require((owned is None and closed==0) or (owned is not None and closed==1),
            'acquired stream leaked or close retried')
    if owned is None:require(words[7]==0,'no-open path invented resource effects')
    else:require(words[7]&3==3,'open/close-attempt observation missing')
    if result['code']==0:
        require(words[2]==0 and words[6]==0 and words[7]==15,'allow without EOF and confirmed close')
        reads=[e for e in events if e['number']==217]
        require(reads and reads[-1]['result']==0,'allow before observed EOF')
    if words[6]==0 and owned is not None:
        require(words[7]&4==4,'successful close was not retained')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode,'isolated -I -B required')
    args.build=args.build.resolve(strict=True)
    args.output.mkdir(parents=True,exist_ok=False)
    args.output=args.output.resolve(strict=True)
    captured={}
    def read(path):
        path=Path(path).resolve(strict=True)
        raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,'qualification input changed')
        captured[path]=raw
        return raw
    for name in ('qualify_namespace.py','qualification_cases.py','native_observer.py','fixture_owner.py'):
        read(HERE/name)
    build_raw=read(args.build/'BUILD.json')
    build=json.loads(build_raw)
    require(build['schema']=='hepta.runtime.retirement-namespace.native-build.v1'
            and build['status']=='PASS' and build['production_qualified'] is False,'build domain differs')
    for path,pin in build['captured_inputs'].items():
        require(PIN(read(path))==pin,'build input changed: '+path)
    owner_path=Path(build['owner_path'])
    require(PIN(read(owner_path))==build['owner'],'native owner changed')
    composition=json.loads(read(args.build/'generated/composition.json'))
    functions=read(args.build/'authoring/reference_functions.py')
    require(PIN(functions)==composition['selected_original_functions'],'original function changed')
    library=ctypes.CDLL(str(owner_path))
    owner=library.retirement_namespace_owner
    owner.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t,
                   ctypes.c_void_p,ctypes.c_size_t]
    owner.restype=ctypes.c_uint32
    records=[]
    def retain(record):
        record['status']='PASS'
        records.append(record)
        with (args.output/'cases.jsonl').open('a') as stream:
            stream.write(json.dumps(record,sort_keys=True)+'\n')
            stream.flush()
    qualify_real(owner,args.output,functions,native_checks,retain)
    qualify_boundaries(owner,args.output,native_checks,retain)
    qualify_parser(owner,args.output,native_checks,retain)
    qualify_kernel_errors(owner,args.output,functions,native_checks,retain)
    for path,raw in captured.items():
        require(path.read_bytes()==raw,'terminal qualification input changed')
    report={'schema':'hepta.runtime.retirement-namespace.qualification.v1','status':'PASS',
            'source':build['source'],'policy':build['policy'],'owner':build['owner'],
            'build':PIN(build_raw),'reference':composition['reference'],
            'original_functions':PIN(functions),'cases':len(records),
            'original_comparisons':sum(r['kind']=='original-kernel-comparison' for r in records),
            'actual_successful_stream_closes':sum(e['number']==3 and e['kernel_result']==0
                 for r in records for e in r['native']['events']),
            'observations':PIN((args.output/'cases.jsonl').read_bytes()),
            'captured_inputs':{str(p):PIN(raw) for p,raw in captured.items()},
            'native_observation_timeout_seconds':20,'original_compiler_budgets':build['compiler_budgets'],
            'all_owned_fixtures_preserved':True,'caller_directory_offsets_preserved':True,
            'independent_directory_stream_qualified':True,'directory_record_parser_in_hia':True,
            'namespace_policy_in_hia':True,'actual_getdents64_qualified':True,
            'terminal_inputs_rechecked':True,'semantic_python_fallback':False,
            'independent_vm_qualified':False,'original_fd_offset_side_effects_preserved':False,
            'cleanup_error_suppression_preserved':False,'whole_retirement_owner_qualified':False,
            'public_route_registered':False,'production_qualified':False,'old_stack_removal_allowed':False}
    (args.output/'QUALIFICATION.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','cases','original_comparisons',
                     'actual_successful_stream_closes')},sort_keys=True),flush=True)

if __name__=='__main__':main()
