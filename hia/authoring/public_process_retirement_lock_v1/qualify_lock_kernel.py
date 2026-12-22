#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual kernel lock failures, interval ownership and mutation controls."""
if not __debug__:
    raise SystemExit('optimized Python disables qualification checks')
import argparse,ctypes,errno,fcntl,hashlib,json,os,platform,stat,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from qualify_lock_basic import Fixture,PIN,Q,U64,require
from lock_kernel_observer import Regs,traced_call

def original_target(functions,fixture,create,exclusive,borrowed):
    def fail(code):raise RuntimeError(code)
    namespace={'os':os,'fcntl':fcntl,'stat':stat,'_retirement_fail':fail,'_hepta_directory_pins':[fixture.request_job]}
    exec(compile(functions,'<unchanged-original-lock-functions>','exec'),namespace)
    def target(source,source_size,output,output_size,workspace,workspace_size):
        descriptor=U64
        try:
            if borrowed:
                namespace['_retirement_validate_live_lock'](fixture.request_borrowed);descriptor=fixture.request_borrowed
            else:descriptor=namespace['_retirement_open_lock'](create,exclusive)
            code,error=0,0
        except OSError as failure:code,error=3,failure.errno
        except RuntimeError as failure:
            codes={'RETIREMENT_UNSAFE_LAUNCH_LOCK':4,'RETIREMENT_LAUNCH_LOCK_REPLACED':9}
            require(str(failure) in codes,'unknown original failure');code,error=codes[str(failure)],0
        ctypes.memmove(output,Q(0,code,error,0,descriptor,0,0,10,code,error,0,0),96)
        return code
    return target

def request(fixture,create=False,exclusive=True,borrowed=False):
    return b'HJLCOP01'+Q(1,0 if borrowed else 1,fixture.request_job,fixture.request_borrowed,int(create),int(exclusive),0)

def mutate(fixture,kind):
    if kind=='hardlink':os.link(fixture.path,fixture.root/'second-link')
    elif kind=='mode-644':fixture.path.chmod(0o644)
    else:
        fixture.path.rename(fixture.root/'retained-original');fixture.displaced=True
        if kind=='replacement':fixture.path.write_bytes(b'replacement\n');fixture.path.chmod(0o600)
        elif kind=='symlink':fixture.path.symlink_to(fixture.root/'retained-original')
        elif kind!='missing':raise ValueError('unknown mutation')

def identities(inventory):return {fd:(row['dev'],row['ino']) for fd,row in inventory.items()}
def normalized(events):return [(e['role'],'opened-fd' if e['role']=='openat' and e['result']>=0 else e['result']) for e in events]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capsule',type=Path,required=True);parser.add_argument('--capsule-sha256',required=True)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode,'isolated -I -B required')
    require(sys.platform=='linux' and platform.machine()=='x86_64' and ctypes.sizeof(Regs)==216,'unqualified tracing ABI')
    root=args.capsule.resolve(strict=True).parent;captured={}
    def read(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,'input changed');captured[path]=raw;return raw
    raw=read(args.capsule);require(PIN(raw)['sha256']==args.capsule_sha256,'capsule manifest changed');manifest=json.loads(raw)
    for name,identity in manifest['files'].items():require(PIN(read(root/name))==identity,'capsule material changed: '+name)
    require(PIN(read(root/'native/retirement-lock.so'))==manifest['native_owner'],'native owner pin differs')
    require(json.loads(read(root/'ABI.json'))==manifest['expected_abi'],'actual host stat/syscall ABI differs')
    args.output.mkdir(parents=True,exist_ok=False);args.output=args.output.resolve(strict=True)
    library=ctypes.CDLL(str(root/'native/retirement-lock.so'));owner=library.retirement_lock_owner
    owner.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t];owner.restype=ctypes.c_uint32
    functions=read(root/'source/reference_functions.py');records=[]
    def retain(row):
        records.append(row)
        with (args.output/'cases.jsonl').open('a') as stream:stream.write(json.dumps(row,sort_keys=True)+'\n');stream.flush()
        print(json.dumps({'completed_cases':len(records),'case':row['case']}),flush=True)
    def one(label,*,kind='valid',create=False,exclusive=True,borrowed=False,inject=None,mutation=None,corrupt=None,compare=True):
        values=[]
        for implementation in (('native','original') if compare else ('native',)):
            fixture=Fixture(args.output/(label+'-'+implementation),kind,borrowed,None)
            try:
                callback=None if mutation is None else dict(role=mutation[0],occurrence=mutation[1],callback=lambda:mutate(fixture,mutation[2]))
                function=owner if implementation=='native' else original_target(functions,fixture,create,exclusive,borrowed)
                result=traced_call(function,request(fixture,create,exclusive,borrowed),borrowed=borrowed,inject=inject,mutation=callback,corrupt=corrupt)
                before=identities(result['descriptor_inventory_at_entry']);after=identities(result['descriptor_inventory_at_return'])
                require(all(after.get(fd)==identity for fd,identity in before.items()),'owner closed a caller descriptor')
                extra=set(after)-set(before)
                close_uncertain=inject is not None and inject['role']=='close' and not inject.get('after_real',False)
                if result['code']==0 and not borrowed:
                    require(extra=={str(result['words'][4])},'success did not hand off exactly one fd')
                elif not close_uncertain:require(not extra,'failed owner leaked a newly opened fd')
                if implementation=='native':
                    require(result['words'][0]==0 and result['words'][1]==result['code'] and result['words'][7]==10,'native terminal differs')
                    require(result['words'][3]==len(result['events']),'native issued count differs from kernel trace')
                    opens=[e for e in result['events'] if e['role']=='openat' and e['result']>=0]
                    closes=[e for e in result['events'] if e['role']=='close']
                    for event in closes:require(opens and event['args'][0]==opens[-1]['result'],'cleanup closed a descriptor it did not open')
                    require(len(closes)<=1,'cleanup close retried')
                result['unclosed_new_descriptors_at_return']=sorted(extra) if result['code'] else []
                result['uncertain_close_effect_was_injected']=close_uncertain
            finally:
                if mutation is not None and mutation[2]=='mode-644':fixture.path.chmod(0o600)
                rollback=fixture.rollback()
            result['rollback']=rollback;values.append(result)
        if compare:
            actual,expected=values
            require((actual['code'],actual['words'][2])==(expected['code'],expected['words'][2]),('original kernel outcome differs',label,actual,expected))
            require(normalized(actual['events'])==normalized(expected['events']),('original kernel sequence differs',label,normalized(actual['events']),normalized(expected['events'])))
        else:
            actual=values[0]
            require(actual['source_mutated_by_test'],'source change boundary missing')
            expected_code=4 if corrupt['role']=='close' else 8
            require(actual['code']==expected_code and actual['words'][5]==3,'source change did not preserve safe owned-fd cleanup')
            if corrupt['role']=='flock':require(actual['words'][6]==1,'successful flock effect was erased')
        retain({'case':label,'native':values[0],'original':values[1] if compare else None,'actual_original_kernel_comparison':compare,
                'python_signal_callback_raised':False,'python_version':sys.version})
    one('baseline-exclusive');one('baseline-shared',exclusive=False);one('baseline-create',kind='missing',create=True)
    one('baseline-borrowed',borrowed=True,exclusive=False)
    for kind in ('mode-644','hardlink','symlink','missing'):one('initial-'+kind,kind=kind)
    one('borrowed-replaced',kind='borrowed-replaced',borrowed=True,exclusive=False)
    for role,occurrence in (('openat',1),('fstat',1),('fstat',2),('newfstatat',1),('newfstatat',2),('flock',1)):
        for error in (errno.EINTR,errno.EIO):
            one('kernel-'+role+'-'+str(occurrence)+'-'+str(error),inject={'role':role,'occurrence':occurrence,'errno':error})
    for after_real in (False,True):
        for error in (errno.EINTR,errno.EIO):
            one('cleanup-close-'+str(error)+'-'+str(int(after_real)),kind='mode-644',inject={'role':'close','occurrence':1,'errno':error,'after_real':after_real})
    one('replaced-after-open',mutation=('openat',1,'replacement'))
    for kind in ('replacement','symlink','missing','hardlink','mode-644'):one('after-lock-'+kind,mutation=('flock',1,kind))
    for role in ('openat','fstat','flock','close'):
        one('source-after-'+role,kind='mode-644' if role=='close' else 'valid',corrupt={'role':role,'occurrence':1},compare=False)
    fixture=Fixture(args.output/'private-boundaries','valid',False,None)
    try:
        good=request(fixture)
        frames=[('empty',b''),('short',good[:-1]),('long',good+b'x'),('magic',b'INVALID!'+good[8:]),
                ('version',good[:8]+Q(2)+good[16:]),('mode',good[:16]+Q(2)+good[24:]),
                ('job-fd',good[:24]+Q(2**31)+good[32:]),('owned-fd',good[:32]+Q(1)+good[40:]),
                ('create',good[:40]+Q(2)+good[48:]),('exclusive',good[:48]+Q(2)+good[56:]),('reserved',good[:56]+Q(1))]
        for name,wire in frames:
            result=traced_call(owner,wire)
            require(result['code']==(5 if name in ('empty','short','long') else 2) and not result['events'],'private frame reached an OS effect')
            require(identities(result['descriptor_inventory_at_entry'])==identities(result['descriptor_inventory_at_return']),'private frame changed fd ownership')
            retain({'case':'frame-'+name,'native':result,'actual_original_kernel_comparison':False})
        for capacity in (0,95,97):
            result=traced_call(owner,good,output_size=capacity);require(result['code']==5 and not result['events'],'output capacity reached kernel')
            retain({'case':'output-capacity-'+str(capacity),'native':result,'actual_original_kernel_comparison':False})
        for capacity in (0,1023,1025):
            result=traced_call(owner,good,workspace_size=capacity);require(result['code']==5 and not result['events'],'workspace capacity reached kernel')
            retain({'case':'workspace-capacity-'+str(capacity),'native':result,'actual_original_kernel_comparison':False})
    finally:boundary_rollback=fixture.rollback()
    for path,initial in captured.items():require(path.read_bytes()==initial,'terminal source changed')
    report={'schema':'hepta.runtime.retirement-lock.kernel-boundaries.v1','status':'PASS','cases':len(records),
            'original_kernel_comparisons':sum(r['actual_original_kernel_comparison'] for r in records),
            'native_owner':manifest['native_owner'],'capsule':PIN(raw),'inputs':{str(p):PIN(b) for p,b in captured.items()},
            'observations':records,'boundary_fixture_rollback':boundary_rollback,'terminal_inputs_rechecked':True,
            'owner_interval_markers_observed':True,'original_kernel_EINTR_compared':True,'actual_post_lock_mutation_compared':True,
            'successful_effect_before_source_guard_checked':True,'one_20_second_deadline_per_observation':True,
            'python_signal_callback_bridge_qualified':False,'public_route_registered':False,'retirement_fence_owner_complete':False,'production_qualified':False}
    (args.output/'QUALIFICATION.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':'PASS','kernel_cases':len(records)}),flush=True)
if __name__=='__main__':main()
