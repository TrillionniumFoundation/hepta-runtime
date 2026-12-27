"""Fixed failure-injection qualification on actual E6 F64 typed artifacts.
No training, model forward, PMF computation or production application.
"""
import argparse,gzip,hashlib,json,os,resource,selectors,signal,stat,struct,subprocess,sys,time
from pathlib import Path
from transaction_recovery import RecoveryStore,RecoveryConflict,SnapshotInvalid,LockBusy,PendingTransaction,identity,encoded,need
from native_backend import NativeBackend,RUNTIME_SHA
from native_quality import NativeQualityGate
PARENT_SHA='06963666c48236b351659a94a2ca68d57a7beb044a61b45ac0f3687210f1b951'
CHILD_SHA='5148de5ad9a89ffa63f97207006ff05f1b8990faa959dddc2d5623b5ed0587c1'
ELF_SHA='0ec33c255385152f08616d2304df9da89e7ce7ba9aae1aecccd69554ddcfee8c'
OBS_SHA='85a0d4ffd8bd53d4e31d0905315906e5c433db9954be52d2dd926d50e81d5c1b'
CASES=('normal_native_rejection','exception_before_hia','exception_after_hia','hia_identity_failure',
       'native_restore_rejected','native_readback_rejected','owned_mcp_exit',
       'sigkill_prepared_journal_restart','writer_lock_contention','unknown_active_conflict','parent_snapshot_corruption','prior_pending_transaction_preserved','prepare_after_journal_exception')
class InjectedFault(RuntimeError):pass
def fixture(root):
    names={'PARENT.safetensors':PARENT_SHA,'CANDIDATE.safetensors':CHILD_SHA,'QUALITY_GATE.so':ELF_SHA,'QUALITY_OBSERVATION.json':OBS_SHA}
    raw={n:(root/n).read_bytes() for n in names}
    for n,h in names.items():need(identity(raw[n])['sha256']==h,'fixed actual fixture '+n)
    p,c=raw['PARENT.safetensors'],raw['CANDIDATE.safetensors'];need(len(p)==len(c)==1656,'actual typed extent')
    off=8+struct.unpack('<Q',p[:8])[0];need(off==480 and p[:off]==c[:off],'identical typed header')
    header=json.loads(p[8:off]);need(header['head147']=={'dtype':'F64','shape':[147],'data_offsets':[0,1176]},'actual F64 tensor shape')
    need(sum(p[off+8*i:off+8*i+8]!=c[off+8*i:off+8*i+8] for i in range(147))==87,'actual 87 changed words')
    need(sum(a!=b for a,b in zip(p,c))==606,'actual 606 changed bytes')
    obs=json.loads(raw['QUALITY_OBSERVATION.json']);args=[int(x,16) for x in obs['argument_hex']]
    need(obs['native_mask']==30 and args[-1]==2 and not obs['external_statistical_validity_verified'],'retained numerical diagnostic only')
    cfg=json.loads((root/'RUNTIME_CONFIG_ORIGINAL.private.json').read_bytes())
    return p,c,args,cfg,{n:identity(v) for n,v in raw.items()}
def ready(x):print(json.dumps(x),flush=True)
def child_mode(a):
    if a.mode=='recover':
        with RecoveryStore(a.case) as s:r=s.recover()
        ready(r);return
    if a.mode=='probe':
        try:
            with RecoveryStore(a.case):pass
        except LockBusy:ready({'lock_rejected':True});return
        raise RuntimeError('competing writer acquired lock')
    if a.mode=='hold':
        with RecoveryStore(a.case):
            ready({'phase':'lock_held'});need(sys.stdin.buffer.read(1)==b'G','controlled lock release')
        return
    if a.mode=='crash':
        parent,child,_,_,_=fixture(a.inputs)
        with RecoveryStore(a.case) as s:
            s.initialize(parent)
            def stop():
                need(s.active()==child and s.journal()['phase']=='prepared','crash window bytes and journal')
                ready({'phase':'candidate_active_journal_prepared','active':identity(s.active())})
                # Parent kills only this newly owned child; no signal handlers.
                need(sys.stdin.buffer.read(1)==b'G','child should be killed before continuation')
            with s.candidate_trial(parent,child,after_active_replace=stop):raise RuntimeError('crash worker unexpectedly continued')
        return
    raise ValueError('unknown worker mode')
def spawn(mode,case,inputs=None):
    cmd=[sys.executable,str(Path(__file__).resolve()),'--mode',mode,'--case',str(case)]
    if inputs is not None:cmd+=['--inputs',str(inputs)]
    return subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=case)
def line(proc,seconds=5):
    sel=selectors.DefaultSelector();sel.register(proc.stdout,selectors.EVENT_READ)
    end=time.monotonic()+seconds;data=b''
    try:
        while time.monotonic()<end:
            for key,_ in sel.select(min(.05,max(0,end-time.monotonic()))):
                b=os.read(key.fileobj.fileno(),4096);need(b,'owned worker EOF before ready');data+=b
                need(len(data)<=8192,'worker message bound')
                if b'\n' in data:
                    first,rest=data.split(b'\n',1);need(not rest,'one ready line');return json.loads(first)
        raise TimeoutError('owned worker readiness timeout')
    finally:sel.close()
def close_owned(proc):
    if proc.poll() is None:
        proc.kill();proc.wait(timeout=5)
    for p in (proc.stdin,proc.stdout,proc.stderr):
        if p is not None:p.close()
def verify_parent(root,parent):
    with RecoveryStore(root) as s:
        need(s.active()==parent,'all 1656 parent bytes restored')
        j=s.journal();need(j['phase']=='rolled_back','durable rolled-back phase')
        need(s.verified('parent',j)==parent,'read-only parent snapshot exact')
        before=os.stat(root/'ACTIVE.safetensors')
        again=s.recover();after=os.stat(root/'ACTIVE.safetensors')
        need(again['backend']=='already_parent' and not again['active_changed'],'active recovery idempotent')
        need((before.st_ino,before.st_mtime_ns,before.st_size)==(after.st_ino,after.st_mtime_ns,after.st_size),'idempotent recovery did not rewrite active')
        return {'final_active':identity(s.active()),'all_1656_parent_bytes_equal':True,'all_147_F64_parent_words_equal':True,
          'journal_phase':s.journal()['phase'],'parent_snapshot_mode':'0400','active_recovery_idempotent':True}

def regular_case(name,root,inputs,binary,parent,child,args,template):
    root.mkdir(mode=0o700);start,cpu=time.monotonic(),time.process_time();backend=None;error=None;stage=None;calls=0;killed=None
    native=name in ('normal_native_rejection','native_restore_rejected','native_readback_rejected','owned_mcp_exit')
    with RecoveryStore(root) as s:
        s.initialize(parent)
        try:
            if native:backend=NativeBackend(binary,root,parent,child,template)
            try:
                with s.candidate_trial(parent,child):
                    need(s.active()==child,'candidate actually active before injection')
                    stage='before_hia'
                    if name=='exception_before_hia':raise InjectedFault('injected before HIA')
                    if name=='hia_identity_failure':
                        stage='hia_identity'
                        with NativeQualityGate(inputs/'QUALITY_GATE.so','0'*64):raise RuntimeError('wrong ELF hash accepted')
                    stage='hia_call'
                    with NativeQualityGate(inputs/'QUALITY_GATE.so',ELF_SHA) as gate:
                        mask=gate.evaluate_words(args);calls+=gate.calls
                        need(mask==30 and gate.calls==1,'actual HIA numerical rejection')
                    stage='after_hia'
                    if name=='exception_after_hia':raise InjectedFault('injected after HIA')
                    if name=='normal_native_rejection':
                        stage='native_inverse'
                        native_parent=backend.restore_and_readback()
                        s.recover(provided_parent=native_parent)
                    elif name=='native_restore_rejected':
                        stage='native_restore'
                        backend.restore_and_readback('invalid_restore_id')
                        raise RuntimeError('invalid restore identifier was accepted')
                    elif name=='native_readback_rejected':
                        stage='native_readback'
                        backend.restore_and_readback('wrong_readback_sha')
                        raise RuntimeError('incorrect full SHA was accepted')
                    elif name=='owned_mcp_exit':
                        stage='native_child_exit';killed=backend.kill_owned_child()
                        backend.restore_and_readback()
                        raise RuntimeError('killed MCP child answered restore')
            except Exception as ex:error={'type':type(ex).__name__,'message':str(ex),'stage':stage}
            if name=='normal_native_rejection':
                need(error is None,'normal path must complete')
                need(any(r['backend']=='provided_exact_parent' and r['active_changed'] for r in s.recoveries),'native inverse bytes used and verified')
            elif name=='exception_before_hia':
                need(error and error['type']=='InjectedFault' and error['stage']=='before_hia' and calls==0,'exact before HIA injection')
            elif name=='exception_after_hia':
                need(error and error['type']=='InjectedFault' and error['stage']=='after_hia' and calls==1,'exact after HIA injection')
            elif name=='hia_identity_failure':
                need(error and error['type']=='ValueError' and error['message']=='native image identity mismatch' and calls==0,'actual HIA image identity rejection')
            elif name in ('native_restore_rejected','native_readback_rejected'):
                target='weight_artifact_restore' if name=='native_restore_rejected' else 'rea_read_model'
                need(error and backend.errors and backend.errors[-1]['tool']==target and not backend.server.unresolved,'confirmed native API fault')
                if name=='native_readback_rejected':need(backend.successes.get('weight_artifact_restore')==1,'actual inverse succeeded before readback fault')
            elif name=='owned_mcp_exit':
                need(error is not None and killed==-9 and backend.server.unresolved,'dead owned MCP restore failure retained')
            if name!='normal_native_rejection':
                need(any(r['backend']=='host_snapshot' and r['active_changed'] for r in s.recoveries),'host fallback actually restored parent')
            need(s.active()==parent,'active full parent after controlled failure')
            recovery_records=list(s.recoveries)
        finally:
            if backend is not None:closed=backend.close()
    check=verify_parent(root,parent)
    native_info=None
    if backend is not None:
        native_info={'tool_attempts':backend.attempts,'successful_tool_returns':backend.successes,
          'errors':backend.errors,'close':backend.close_receipt,'owned_child_kill_exit_code':killed,
          'unknown_request_not_retried':bool(backend.server.unresolved)}
        if name!='owned_mcp_exit':
            need(backend.close_receipt.get('exit_code')==0 and backend.close_receipt.get('forced_close') is None,'normal native close')
    return {'case':name,'passed':True,'candidate_was_published':True,'injected_error':error,'native_HIA_calls':calls,
      'real_native_runtime':native_info,'recoveries':recovery_records,**check,
      'CPU_self_seconds':time.process_time()-cpu,'wall_seconds':time.monotonic()-start}

def special_case(name,root,inputs,parent,child):
    root.mkdir(mode=0o700);start,cpu=time.monotonic(),time.process_time()
    if name=='sigkill_prepared_journal_restart':
        proc=spawn('crash',root,inputs)
        try:
            msg=line(proc);need(msg['phase']=='candidate_active_journal_prepared','controlled post-publication crash point')
            proc.kill();code=proc.wait(timeout=5);need(code==-signal.SIGKILL,'actual owned child SIGKILL')
            need((root/'ACTIVE.safetensors').read_bytes()==child,'candidate persisted after kill')
            j=json.loads((root/'JOURNAL.json').read_bytes());need(j['phase']=='prepared','publication-before-journal-advance window')
        finally:close_owned(proc)
        cmd=[sys.executable,str(Path(__file__).resolve()),'--mode','recover','--case',str(root)]
        completed=subprocess.run(cmd,capture_output=True,timeout=5,check=False)
        need(completed.returncode==0 and not completed.stderr,'fresh process recovery completed')
        result=json.loads(completed.stdout)
        need(result['backend']=='host_snapshot' and result['previous_phase']=='prepared','restarted solely from durable journal and snapshots')
        out={'case':name,'passed':True,'candidate_was_published':True,'owned_child_signal_exit':code,'phase_after_crash':'prepared',
             'restart_recovery':result,'new_recovery_process':True,'recovery_worker_received_fixture_paths':False,**verify_parent(root,parent)}
    elif name=='writer_lock_contention':
        with RecoveryStore(root) as s:s.initialize(parent)
        before=identity((root/'ACTIVE.safetensors').read_bytes());holder=spawn('hold',root)
        try:
            need(line(holder)['phase']=='lock_held','holder owns kernel lock')
            probe=subprocess.run([sys.executable,str(Path(__file__).resolve()),'--mode','probe','--case',str(root)],capture_output=True,timeout=5,check=False)
            need(probe.returncode==0 and json.loads(probe.stdout)['lock_rejected'] is True,'competing process rejected')
            need(identity((root/'ACTIVE.safetensors').read_bytes())==before,'contender did not change active')
            holder.stdin.write(b'G');holder.stdin.flush();need(holder.wait(timeout=5)==0,'holder released normally')
        finally:close_owned(holder)
        with RecoveryStore(root) as s:need(s.active()==parent,'lock reacquired with parent intact')
        out={'case':name,'passed':True,'competing_process_rejected':True,'active_unchanged':True,'lock_reacquired_after_release':True,'final_active':before}
    elif name=='unknown_active_conflict':
        unknown=b'UNRECOGNIZED-INDEPENDENT-WRITER-CONTENT'
        with RecoveryStore(root) as s:
            s.initialize(parent);caught=False
            try:
                with s.candidate_trial(parent,child):s.atomic('ACTIVE.safetensors',unknown)
            except RecoveryConflict:caught=True
            need(caught and s.active()==unknown and s.journal()['phase']=='published','unknown active preserved, recovery refused')
            need(s.verified('parent',s.journal())==parent,'parent snapshot still intact')
        out={'case':name,'passed':True,'expected_fail_closed':True,'unknown_active_overwritten':False,
             'final_active':identity(unknown),'journal_phase':'published','parent_snapshot_intact':True}
    elif name=='parent_snapshot_corruption':
        with RecoveryStore(root) as s:
            s.initialize(parent);caught=False
            try:
                with s.candidate_trial(parent,child):
                    # Intentional corruption in this isolated test only.
                    namep=s.journal()['parent']['file'];victim=root/namep
                    # Bypass the component through explicit same-owner test tampering.
                    os.chmod(victim,0o600);victim.write_bytes(b'CORRUPTED-SNAPSHOT')
            except SnapshotInvalid:caught=True
            need(caught and s.active()==child,'untrusted snapshot must not overwrite active')
        out={'case':name,'passed':True,'expected_fail_closed':True,'corrupt_snapshot_rejected':True,
             'active_not_overwritten_from_untrusted_snapshot':True,'final_active':identity(child)}
    elif name=='prior_pending_transaction_preserved':
        with RecoveryStore(root) as s:
            s.initialize(parent);s.prepare(parent,child);s.publish()
            before=s.read('JOURNAL.json');old_id=s.journal()['transaction_id'];caught=False
            try:
                with s.candidate_trial(parent,child):raise RuntimeError('pending trial unexpectedly entered')
            except PendingTransaction:caught=True
            need(caught and s.read('JOURNAL.json')==before and s.active()==child,'rejected new trial must not clean older pending transaction')
            prior=s.recover()
            need(prior['backend']=='host_snapshot' and prior['active_changed'],'separate explicit recovery of older transaction')
        out={'case':name,'passed':True,'candidate_was_published':True,'new_trial_rejected':True,'old_pending_journal_byte_unchanged':True,
             'old_candidate_active_unchanged_by_rejected_trial':True,'explicit_old_transaction_recovery':prior,**verify_parent(root,parent)}
    elif name=='prepare_after_journal_exception':
        with RecoveryStore(root) as s:
            s.initialize(parent);original_event=s.event;caught=False
            def injected_event(event,**data):
                if event=='prepared':
                    need(s.journal()['phase']=='prepared' and s.active()==parent,'durable own prepared journal before injected exception')
                    raise InjectedFault('injected after durable prepared journal')
                return original_event(event,**data)
            s.event=injected_event
            try:
                with s.candidate_trial(parent,child):raise RuntimeError('publication unexpectedly reached')
            except InjectedFault:caught=True
            need(caught and s.active()==parent and s.journal()['phase']=='rolled_back','own prepared transaction cleaned after prepare exception')
            need(len(s.recoveries)==1 and not s.recoveries[0]['active_changed'],'parent remained active; no candidate publication')
        out={'case':name,'passed':True,'prepared_journal_exception_observed':True,
             'candidate_ever_published':False,'original_exception_preserved':True,**verify_parent(root,parent)}
    else:raise ValueError(name)
    out.update(CPU_self_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-start)
    return out

def source_bindings():
    base=Path(__file__).resolve().parent
    names=('transaction_recovery.py','native_backend.py','fault_injection_harness.py',
           'common.py','mcp_bounded.py','native_quality.py')
    return {name:identity((base/name).read_bytes()) for name in names}
def binary_binding(path):
    p=Path(path);need(p.is_absolute() and p.resolve(strict=True)==p,'absolute retained binary')
    st=p.stat();need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size==61627936,'retained binary extent')
    need(st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700,'retained binary custody')
    h=hashlib.sha256()
    with p.open('rb') as f:
        for block in iter(lambda:f.read(65536),b''):h.update(block)
    need(h.hexdigest()==RUNTIME_SHA,'retained binary SHA before or after qualification')
    return {'bytes':st.st_size,'sha256':h.hexdigest(),'mode':'0700','owned_by_current_uid':True,'nlink':st.st_nlink}
def write_obj(path,obj):
    data=encoded(obj);need(len(data)<2<<20,'bounded qualification report')
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        view=memoryview(data)
        while view:
            n=os.write(fd,view);need(n>0,'report short write');view=view[n:]
        os.fsync(fd)
    finally:os.close(fd)
    directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:os.fsync(directory)
    finally:os.close(directory)
    need(path.read_bytes()==data,'report byte readback')
    return identity(data)
def run_qualification(a):
    start,cpu=time.monotonic(),time.process_time()
    child_before=resource.getrusage(resource.RUSAGE_CHILDREN)
    need(a.inputs is not None and a.binary is not None and a.out is not None,'qualification arguments')
    inputs=a.inputs.resolve(strict=True);binary=a.binary.resolve(strict=True);out=a.out
    need(out.is_absolute() and not out.exists(),'fresh isolated result root')
    out.mkdir(mode=0o700);casebase=out/'cases';casebase.mkdir(mode=0o700)
    parent,child,args,template,input_pins=fixture(inputs)
    sources=source_bindings();retained=binary_binding(binary)
    protocol={'schema':'hepta.wsp.failure-recovery-protocol.v1','cases':list(CASES),
      'fixture':input_pins,'sources':sources,'retained_Runtime':retained,
      'actual_typed_tensor':{'coordinates':147,'changed_F64_words':87,'changed_bytes':606,'artifact_bytes':1656},
      'ordering':['exclusive cooperating writer lock','readonly parent and candidate snapshots with fsync',
        'prepared journal file and directory fsync','candidate atomic replace and directory fsync','published journal',
        'quality or injected fault','native inverse plus full readback, or host snapshot fallback','full parent byte verification'],
      'crash_window':'candidate active, durable journal still prepared',
      'recovery_worker_inputs':['isolated case directory only'],
      'quality_scope':'retained prior numerical diagnostic only; no new quality evaluation',
      'new_model_forwards':0,'new_PMFs':0,'training_updates':0,'production_writes':0,
      'recovery_scope':'temporary candidate trials request owned-transaction rollback on exit; conflicts fail closed; no adoption or deployment API',
      'not_claimed':['hostile same-owner tamper resistance','lock compliance by unrelated writers',
        'arbitrary hardware power-loss or failed-filesystem durability','whole transaction implemented in HIA',
        'new population model-quality evidence']}
    protocol_pin=write_obj(out/'PROTOCOL.public.json',protocol)
    cases=[];failure=None
    for i,name in enumerate(CASES):
        try:
            if i<7:result=regular_case(name,casebase/name,inputs,binary,parent,child,args,template)
            else:result=special_case(name,casebase/name,inputs,parent,child)
            cases.append(result);write_obj(out/(str(i+1).zfill(2)+'_'+name+'.public.json'),result)
        except BaseException as ex:
            failure={'case':name,'type':type(ex).__name__,'message':str(ex)}
            write_obj(out/'FAILURE.private.json',failure);break
    need(source_bindings()==sources,'sources unchanged during execution')
    post=binary_binding(binary);need(post==retained,'retained Runtime unchanged')
    waited=resource.getrusage(resource.RUSAGE_CHILDREN)
    self_seconds=time.process_time()-cpu;child_seconds=(waited.ru_utime+waited.ru_stime)-(child_before.ru_utime+child_before.ru_stime)
    attempts={};successes={};hia=0
    for r in cases:
        hia+=r.get('native_HIA_calls',0);n=r.get('real_native_runtime')
        if n:
            for key,v in n['tool_attempts'].items():attempts[key]=attempts.get(key,0)+v
            for key,v in n['successful_tool_returns'].items():successes[key]=successes.get(key,0)+v
    complete=failure is None and len(cases)==len(CASES) and all(c['passed'] for c in cases)
    summary={'schema':'hepta.wsp.failure-recovery-result.v1','complete':complete,'cases_passed':len(cases),
      'cases_planned':len(CASES),'failure':failure,'protocol':protocol_pin,'sources':sources,'fixture':input_pins,
      'retained_Runtime_before':retained,'retained_Runtime_after':post,'cases':cases,
      'counts':{'native_HIA_calls':hia,'native_tool_attempts':attempts,'native_successful_tool_returns':successes,
        'parent_bytes_verified_and_idempotent_cases':sum(bool(c.get('all_1656_parent_bytes_equal')) for c in cases),
        'candidate_to_parent_restoration_cases':sum(bool(c.get('all_1656_parent_bytes_equal')) and bool(c.get('candidate_was_published')) for c in cases),
        'lock_contention_parent_unchanged':sum(bool(c.get('competing_process_rejected')) for c in cases),
        'expected_fail_closed_conflict_cases':sum(bool(c.get('expected_fail_closed')) for c in cases),
        'new_model_forwards':0,'new_PMFs':0,'training_updates':0,'production_writes':0},
      'measured_from_harness_main':{'self_CPU_seconds':self_seconds,'waited_children_CPU_seconds':child_seconds,
        'total_CPU_seconds':self_seconds+child_seconds,'wall_seconds':time.monotonic()-start,
        'excludes_harness_imports':True,'includes_actual_native_children_and_worker_processes':True},
      'scope':protocol['recovery_scope'],'quality_scope':protocol['quality_scope'],'not_claimed':protocol['not_claimed']}
    if complete:
        need(hia==5,'fixed actual HIA call count')
        need(sum(attempts.values())==12 and sum(successes.values())==9,'fixed native attempt and success counts')
        need(summary['counts']['parent_bytes_verified_and_idempotent_cases']==10,'ten complete parent verification paths')
        need(summary['counts']['candidate_to_parent_restoration_cases']==9,'nine candidate to parent restore paths')
        need(summary['counts']['expected_fail_closed_conflict_cases']==2,'two explicit refusals')
    pin=write_obj(out/'RESULT.public.json',summary)
    ready({'complete':complete,'cases_passed':len(cases),'result':pin,'counts':summary['counts'],
           'measured_from_harness_main':summary['measured_from_harness_main']})
    if not complete:raise RuntimeError('qualification failure retained; see FAILURE.private.json')
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--mode',choices=('recover','probe','hold','crash'))
    p.add_argument('--case',type=Path);p.add_argument('--inputs',type=Path)
    p.add_argument('--binary',type=Path);p.add_argument('--out',type=Path)
    a=p.parse_args()
    if a.mode:
        need(a.case is not None,'worker case directory');child_mode(a)
    else:run_qualification(a)
if __name__=='__main__':main()
