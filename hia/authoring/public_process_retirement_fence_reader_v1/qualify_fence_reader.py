#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify the native fence OS reader without claiming record or full owner acceptance."""
if not __debug__:
    raise SystemExit('optimized Python disables qualification checks; use -I -B without -O/-OO')
import argparse
import collections
import ctypes
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from native_observer import PIN,U64,require
from qualification_cases import run_cases

def native_checks(result,fixture):
    require(result['trailing_guard_pages'] and result['prefix_canaries_unchanged']
            and result['owned_child_exit_observed'],'native boundary or child custody missing')
    if result['code']==5:
        require(result['events']==[] and result['caller_cleanup_events']==[],'bad extents reached kernel')
        return
    words=result['words'];events=result['events']
    require(words[:2]==[0,result['code']] and words[3]==len(events),'terminal/count differs')
    acquired=None
    close_count=0
    read_successes=0
    for event in events:
        role,args,number=event['operation'],event['args'],event['number']
        if role=='open':
            require(number==257 and args[0]==fixture.request_fd and args[2]==657408 and args[3]==0
                    and event['path_hex']==b'launch.json'.hex(),'open left original file domain')
            if event['result']>=0:
                require(acquired is None and event['result'] not in (fixture.directory_fd,fixture.lock_fd),
                        'open reused borrowed descriptor')
                acquired=event['result']
        elif role in ('private-stat','before-stat','after-stat'):
            require(number==5 and acquired is not None and args[0]==acquired and close_count==0,
                    'native fstat targeted wrong fd')
        elif role=='uid':require(number==107,'wrong euid boundary')
        elif role=='read':
            require(number==0 and acquired is not None and args[0]==acquired and args[2]==8193
                    and close_count==0,'read left original fd/extent')
            if event['result']>=0:read_successes+=1
        elif role=='path-stat':
            require(number==262 and args[0]==fixture.request_fd and args[3]==256
                    and event['path_hex']==b'launch.json'.hex(),'path identity followed wrong entry')
        elif role=='close':
            require(number==3 and acquired is not None and args[0]==acquired and close_count==0,
                    'close touched borrowed/unowned fd')
            close_count+=1
            require(event['kernel_result']==0 and event['fd_absent_after_kernel_close'],
                    'actual owned descriptor not closed')
        else:raise AssertionError(('extra native operation',event))
    require(read_successes<=1,'short read was filled by additional reads')
    if result['code']==0:
        require(acquired is not None and close_count==0 and words[4]==acquired and words[7]==31
                and words[2]==words[6]==0 and words[5]<=8192,'invalid successful ownership transfer')
        live=result['live_acquired_fd_at_return']
        require(live is not None and live['position']==words[5]
                and live['flags']&657408==657408,'returned descriptor missing original flags or cursor')
        require(result['raw']==PIN(fixture.raw),'raw returned bytes differ from unchanged fixture')
        cleanup=result['caller_cleanup_events']
        require(len(cleanup)==1 and cleanup[0]['operation']=='close' and cleanup[0]['result']==0
                and cleanup[0]['fd_absent_after_kernel_close'],'caller did not close transferred fd')
    else:
        require(words[4]==U64 and result['live_acquired_fd_at_return'] is None
                and result['caller_cleanup_events']==[],'failure leaked/transferred a descriptor')
        require(close_count==(1 if acquired is not None else 0),'failure cleanup count differs')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode,'isolated -I -B required')
    args.build=args.build.resolve(strict=True);args.output.mkdir(parents=True,exist_ok=False)
    args.output=args.output.resolve(strict=True)
    captured={}
    def read(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,'input changed')
        captured[path]=raw;return raw
    for name in ('qualify_fence_reader.py','qualification_cases.py','native_observer.py','fixture_owner.py'):
        read(HERE/name)
    build_raw=read(args.build/'BUILD.json');build=json.loads(build_raw)
    require(build['schema']=='hepta.runtime.retirement-fence-reader.native-build.v1'
            and build['status']=='PASS' and not build['production_qualified'],'build domain differs')
    for path,pin in build['captured_inputs'].items():require(PIN(read(path))==pin,'build input changed')
    require(PIN(read(build['owner_path']))==build['owner'],'actual owner changed')
    functions=read(args.build/'authoring/reference_functions.py')
    composition=json.loads(read(args.build/'generated/composition.json'))
    require(PIN(functions)==composition['selected_original_functions'],'original selection changed')
    helper_paths=[path for path,pin in build['captured_inputs'].items() if pin==composition['reference']]
    require(len(helper_paths)==1,'ambiguous helper reference')
    helper=read(helper_paths[0])
    library=ctypes.CDLL(build['owner_path']);owner=library.retirement_fence_reader_owner
    owner.argtypes=[ctypes.c_void_p,ctypes.c_size_t]*3;owner.restype=ctypes.c_uint32
    rows=[]
    def retain(row):
        row['status']='PASS';rows.append(row)
        with (args.output/'cases.jsonl').open('a') as stream:
            stream.write(json.dumps(row,sort_keys=True)+'\n');stream.flush()
    run_cases(owner,args.output,functions,helper,native_checks,retain)
    for path,raw in captured.items():require(path.read_bytes()==raw,'terminal input changed')
    native=[r['native'] for r in rows]
    report={'schema':'hepta.runtime.retirement-fence-reader.qualification.v1','status':'PASS',
        'cases':len(rows),'case_kinds':dict(collections.Counter(r['kind'] for r in rows)),
        'source':build['source'],'policy':build['policy'],'owner':build['owner'],
        'reference':composition['reference'],'private_reference':composition['private_reference'],
        'original_functions':PIN(functions),'build':PIN(build_raw),
        'observations':PIN((args.output/'cases.jsonl').read_bytes()),
        'returned_fds_observed_live':sum(r['code']==0 for r in native),
        'actual_error_path_closes':sum(e['operation']=='close' and e['kernel_result']==0
                                       for r in native for e in r['events']),
        'actual_caller_closes':sum(len(r['caller_cleanup_events']) for r in native),
        'original_private_fstat_function_leaks_observed':sum(
            r.get('original',{}).get('live_acquired_fd_at_return') is not None
            and r['original']['code']!=0 for r in rows),
        'original_function_leak_semantics_preserved':False,
        'original_close_exception_masking_preserved':False,
        'original_compiler_budgets':build['compiler_budgets'],'native_observation_timeout_seconds':20,
        'captured_inputs':{str(path):PIN(raw) for path,raw in captured.items()},
        'terminal_inputs_rechecked':True,'one_successful_read_maximum':True,
        'successful_fd_transferred_to_caller':True,'all_owned_fixtures_preserved_or_restored':True,
        'semantic_python_fallback':False,'independent_vm_qualified':False,
        'record_semantics_qualified':False,'whole_retirement_owner_qualified':False,
        'public_route_registered':False,'production_qualified':False,'old_stack_removal_allowed':False}
    (args.output/'QUALIFICATION.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','cases','returned_fds_observed_live',
                     'actual_error_path_closes','original_private_fstat_function_leaks_observed')},sort_keys=True),flush=True)

if __name__=='__main__':main()
