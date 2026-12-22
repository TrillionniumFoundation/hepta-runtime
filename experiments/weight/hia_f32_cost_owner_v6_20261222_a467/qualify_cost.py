# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual native, quota, timer, invalid-replay and cold-recovery qualification."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import json,os,resource,struct,subprocess,sys,time
from owner_metadata_v2 import OwnerRejected,wire
from cost_owner import CostedF32Owner,BudgetExpired
from bounded_backend import BudgetBackend
from qualify import COMPILER,pin,save,require,synthetic

HERE=Path(__file__).resolve().parent
BASE=HERE.parent
PRIOR=BASE/'f32-paged-owner-v3/run'
COMPILER_ROOT=BASE/'worker_source'
SNAP=Path('/home/qian-qi/wsp-scorer1-a467-20261222-a7-rog/run/payload/snapshot')
POLICY={'schema':'hepta.wsp.transaction-cost-contract.v2','max_pages':12,'max_native_calls':13000,
 'max_total_cpu_ms':20000,'max_host_cpu_ms':5000,'max_total_wall_ms':20000,
 'per_page_wall_ms':500,'cleanup_reserve_ms':5000,'host_cleanup_cpu_ms':10}

def service_and_backend():
    sys.path.insert(0,str(COMPILER_ROOT))
    from hepta.hia_agent_service import HIAAgentService
    from hepta.hia_agent_contract import installation_manifest
    require(subprocess.check_output(['git','rev-parse','HEAD'],cwd=COMPILER_ROOT,text=True).strip()==COMPILER,'compiler changed')
    ids=installation_manifest()
    original=json.loads((PRIOR/'RESULT.json').read_bytes())
    require(ids==original['installation'],'installed closure changed')
    service=HIAAgentService(PRIOR/'hia-state',artifact_roots=(PRIOR/'inputs',))
    return service,BudgetBackend(service),ids

def binding(raw):
    return {'dtype':'f32le','shape':[len(raw)//4],'tensor_name':'cost.qualification.raw',
      'initial_sha256':pin(raw)['sha256'],'inference_representation':'raw-mechanism-fixture',
      'inference_equivalence_attested':False}

def error_code(fn,allowed):
    try:fn();raise AssertionError('expected refusal '+str(allowed))
    except (OwnerRejected,BudgetExpired) as e:
        require(e.code in allowed,'unexpected refusal '+e.code)
        return e.code

def point(raw,indices):
    edits=[[i,struct.unpack_from('<I',raw,4*i)[0],struct.unpack_from('<I',raw,4*i)[0]^1] for i in indices]
    output=bytearray(raw)
    for i,old,new in edits:struct.pack_into('<I',output,4*i,new)
    return edits,bytes(output)

def child_observe(path):
    info=json.loads(Path(path).read_bytes())
    owner=CostedF32Owner(info['database'],None,quality_validator=lambda _: (_ for _ in ()).throw(AssertionError('observer cannot evaluate')),
                        cost_contract=info['policy'])
    before=owner.budget_status(info['stage'])
    report={'head':owner.inspect(),'budget':before}
    if info.get('attempt_decision'):
        report['code']=error_code(lambda:owner.decide('cold-fresh-decision',owner.inspect(),info['decision']),
                                 {'E_WSP_COST_UNKNOWN','E_WSP_BUSY','E_WSP_COST_WALL','E_WSP_COST_HOST_CPU'})
        report['budget_after']=owner.budget_status(info['stage'])
    owner.close()
    print(wire(report).decode())

def child_crash(path):
    info=json.loads(Path(path).read_bytes())
    service,backend,_=service_and_backend()
    owner=CostedF32Owner(info['database'],backend,quality_validator=json.loads,cost_contract=info['policy'])
    raw=bytes.fromhex(info['parent_hex'])
    head=owner.initialize(backend.put(raw,'wsp-cost-crash-parent',{}),binding(raw))
    edits,candidate=point(raw,[0])
    def die(*_):
        marker={'point':'after durable owner/CPU/page reservation, before runner invocation','native_dispatch_from_this_hook':False}
        save(Path(info['marker']),marker)
        os._exit(77)
    backend.page_hook=die
    owner.stage('crash-original',head,info['lease'],edits,candidate_sha256=pin(candidate)['sha256'],mode='buffer')
    raise AssertionError('crash hook did not run')

def main():
    started=time.monotonic();cpu=time.process_time();out=HERE/'run';out.mkdir(mode=0o700)
    service,backend,ids=service_and_backend()
    leases={m:service.acquire_slot('wsp-f32-pages/20261222-a467/'+m) for m in ('buffer','scalar')}
    require(all(x['generation']=='0' for x in leases.values()),'retained code epoch changed')
    checks=[];owners=[];allowed=set()
    def quality(raw):
        if sha256(raw).hexdigest() not in allowed:
            raise OwnerRejected('E_WSP_QUALITY_SOURCE','untrusted frozen fixture')
        return json.loads(raw)
    def decision(parent,candidate,accepted=False):
        raw=wire({'schema':'hepta.wsp.cost-qualification-rejection-fixture.v1','parent_sha256':pin(parent)['sha256'],
          'candidate_sha256':pin(candidate)['sha256'],'accepted':accepted,'evaluation_complete':True,
          'scientific_quality_claim':False})
        allowed.add(sha256(raw).hexdigest())
        return backend.put(raw,'wsp-cost-fixed-quality-fixture',{})
    def create(name,raw,policy=None,validator=None):
        owner=CostedF32Owner(out/(name+'.sqlite3'),backend,quality_validator=validator or quality,cost_contract=policy or POLICY)
        owners.append(owner);head=owner.initialize(backend.put(raw,'wsp-cost-parent',{'name':name}),binding(raw))
        return owner,head
    def stage(owner,head,raw,edits,candidate,key='stage',mode='buffer'):
        return owner.stage(key,head,leases[mode],edits,candidate_sha256=pin(candidate)['sha256'],mode=mode)
    def checkpoint(label,owner,key):
        save(out/(label+'.cost.json'),owner.budget_status(key))
    simple=struct.pack('<3072I',*([0x3f800000]*3072))
    edits,target=point(simple,[0,1024,2048])
    for label,change,mode in [
        ('pages',{'max_pages':5},'buffer'),
        ('function-calls',{'max_native_calls':5},'buffer'),
        ('scalar-function-calls',{'max_native_calls':5},'scalar'),
        ('cpu-reservation',{'max_total_cpu_ms':6000},'buffer'),
        ('wall-reservation',{'max_total_wall_ms':6500},'buffer')]:
        owner,head=create('preflight-'+label,simple,{**POLICY,**change})
        before=len(backend.log)
        code=error_code(lambda:stage(owner,head,simple,edits,target,mode=mode),{'E_WSP_COST_PREFLIGHT'})
        require(len(backend.log)==before and owner.inspect()==head,'preflight executed or changed head')
        checks.append({'name':label,'code':code,'native_calls':0})
    bad={**POLICY,'max_pages':True}
    code=error_code(lambda:CostedF32Owner(out/'bad-type.sqlite3',backend,quality_validator=quality,cost_contract=bad),{'E_WSP_COST_POLICY'})
    checks.append({'name':'typed-boolean-cost-policy','code':code,'native_calls':0})
    actual=b''.join((SNAP/('parent_scorer_1.part%02d.f32le'%i)).read_bytes() for i in range(3))
    require(pin(actual)=={'bytes':2359296,'sha256':'741ead2a4b64e46c5d08511aee1a7b4ba8e476a97d95b25e8f4352bfdb5ad26b'},'parent differs')
    rows=(SNAP/'base_scorer_1_rows.part00.f32le').read_bytes()
    require(pin(rows)=={'bytes':12288,'sha256':'a2ade4eb770e6b4a653706d6d2ba0a7e22b5979b113547a1d64e660816e15951'},'base rows differ')
    base=rows+actual[len(rows):]
    triples=[[i,x[0],y[0]] for i,(x,y) in enumerate(zip(struct.iter_unpack('<I',actual),struct.iter_unpack('<I',base))) if x!=y]
    require(len(triples)==3070,'actual write set differs')
    original_count=len(backend.log)
    owner,head=create('actual-original3070',actual)
    staged=stage(owner,head,actual,triples,base)
    pending=owner.inspect();cost_before=owner.budget_status('stage')
    require(staged['status']=='staged' and pending['artifact']==head['artifact'],'prefix became visible')
    # Bad quality is a durable completed phase error, not a reusable key.
    bad_decision=decision(actual,actual,False)
    code=error_code(lambda:owner.decide('bad-quality',pending,bad_decision),{'E_WSP_QUALITY_BINDING'})
    bad_cost=owner.budget_status('stage');count=len(backend.log)
    old_validator=owner.raw.quality_validator
    owner.raw.quality_validator=lambda _:(_ for _ in ()).throw(RuntimeError('validator deliberately offline'))
    replay_code=error_code(lambda:owner.decide('bad-quality',pending,bad_decision),{'E_WSP_QUALITY_BINDING'})
    conflict=error_code(lambda:owner.decide('bad-quality',pending,decision(actual,base)),{'E_WSP_REQUEST_CONFLICT'})
    require(owner.budget_status('stage')==bad_cost and len(backend.log)==count,'bad phase replay consumed work')
    owner.raw.quality_validator=old_validator
    info={'database':str(out/'actual-original3070.sqlite3'),'policy':POLICY,'stage':'stage'}
    save(out/'reopen-info.json',info)
    p=subprocess.run([sys.executable,'-B','-E','-s',str(Path(__file__)),'--observe',str(out/'reopen-info.json')],
                     capture_output=True,timeout=15)
    save(out/'reopen.stdout',p.stdout);save(out/'reopen.stderr',p.stderr)
    require(p.returncode==0,'cold observer failed')
    cold=json.loads(p.stdout)
    require(cold['budget']==bad_cost and cold['head']==pending,'cold reopen renewed quota or head')
    reject=decision(actual,base)
    rollback=owner.decide('reject',pending,reject)
    require(rollback['complete_parent_restored'] and owner.read(rollback['head']['artifact'])==actual,'full original inverse failed')
    cost=owner.budget_status('stage')
    require(cost['pages_charged']==6 and cost['native_calls_charged']==6
        and cost['native_cpu_charged_ns']==6000000000 and cost['host_spent_ns']>0
        and cost['status']=='complete' and cost['host_reserved_ns']==0,'whole transaction accounting differs')
    require(len(backend.log)-original_count==6,'actual native call count differs')
    owner.raw.quality_validator=lambda _:(_ for _ in ()).throw(RuntimeError('offline after completion'))
    replay=owner.decide('reject',pending,reject)
    require(replay==rollback and owner.budget_status('stage')==cost and len(backend.log)-original_count==6,'completed replay consumed work')
    changed={**POLICY,'max_total_cpu_ms':POLICY['max_total_cpu_ms']+1}
    policy_code=error_code(lambda:CostedF32Owner(out/'actual-original3070.sqlite3',backend,quality_validator=quality,cost_contract=changed),{'E_WSP_COST_POLICY'})
    checkpoint('actual-original3070',owner,'stage')
    checks.append({'name':'actual3070-cold-reopen-full-inverse-completed-replay','native_calls':6,
      'bad_quality_code':code,'bad_quality_replay':replay_code,'changed_key_binding':conflict,
      'changed_policy':policy_code,'full_parent_restored':True,'native_cpu_cap_charged_ns':cost['native_cpu_charged_ns'],
      'host_cpu_spent_ns':cost['host_spent_ns'],'deadline_preserved':True})
    syn_parent,syn_target,syn_edits=synthetic()
    owner,head=create('full6142-scalar',syn_parent)
    before=len(backend.log)
    staged=stage(owner,head,syn_parent,syn_edits,syn_target,mode='scalar')
    require(staged['status']=='staged','full scalar transaction failed')
    rollback=owner.decide('reject',staged['head'],decision(syn_parent,syn_target))
    scalar_cost=owner.budget_status('stage')
    require(rollback['complete_parent_restored'] and owner.read(rollback['head']['artifact'])==syn_parent
            and scalar_cost['pages_charged']==12 and scalar_cost['native_calls_charged']==12284,
            'full scalar accounting or inverse differs')
    checkpoint('full6142-scalar',owner,'stage')
    checks.append({'name':'full6142-scalar-count-contract','native_calls':sum(x['native_calls'] for x in backend.log[before:]),
        'native_subprocesses':len(backend.log)-before,'page_caps_charged':12,'full_parent_restored':True})
    for which in ('forward','inverse'):
        owner,head=create('fault-'+which,simple);before=len(backend.log)
        if which=='inverse':
            staged=stage(owner,head,simple,edits,target);pending=owner.inspect()
        fault_start=len(backend.log)
        def fault(index,*_):
            if index==fault_start+1:raise RuntimeError('injected second page result unavailable')
        backend.page_hook=fault
        try:
            if which=='forward':stage(owner,head,simple,edits,target)
            else:owner.decide('reject',pending,decision(simple,target))
            raise AssertionError('fault did not occur')
        except RuntimeError as e:require('injected second page' in str(e),'unexpected fault')
        finally:backend.page_hook=None
        current=owner.inspect();cost=owner.budget_status('stage')
        require(current['artifact']==head['artifact'] and cost['status']=='unknown'
            and cost['calls'][-1]['outcome']=='intent' and cost['calls'][-1]['actual_cpu_ns'] is None,'unknown cost was refunded')
        if which=='forward':
            same=error_code(lambda:stage(owner,head,simple,edits,target),{'E_WSP_UNKNOWN'})
        else:
            same=error_code(lambda:owner.decide('reject',pending,decision(simple,target)),{'E_WSP_UNKNOWN'})
        count=len(backend.log)
        fresh=error_code(lambda:stage(owner,current,simple,edits,target,key='fresh'),{'E_WSP_BUSY','E_WSP_COST_UNKNOWN'})
        require(len(backend.log)==count,'unknown effect replayed')
        checkpoint('fault-'+which,owner,'stage')
        checks.append({'name':'injected-'+which+'-fault','known_native_calls':len(backend.log)-before,
           'native_page_caps_charged':cost['pages_charged'],'last_call_measurement':None,
           'same_key':same,'fresh_key':fresh,'active_parent_unchanged':True})
    small=struct.pack('<16I',*([0x3f800000]*16));one,small_target=point(small,[0])
    cpu_policy={**POLICY,'max_host_cpu_ms':150}
    owner,head=create('cpu-watchdog',small,cpu_policy)
    staged=stage(owner,head,small,one,small_target);pending=owner.inspect()
    def burn(_):
        n=0
        while True:n=(n+1)%1048576
    owner.raw.quality_validator=burn
    code=error_code(lambda:owner.decide('cpu-burn',pending,decision(small,small_target)),{'E_WSP_COST_HOST_CPU'})
    c=owner.budget_status('stage')
    require(c['status']=='unknown' and owner.inspect()['artifact']==head['artifact'],'host CPU timeout published')
    require(c['host_spent_ns']<=cpu_policy['max_host_cpu_ms']*1000000,'observed host CPU exceeds original nominal contract')
    checkpoint('cpu-watchdog',owner,'stage')
    checks.append({'name':'actual-host-CPU-watchdog','code':code,'host_cpu_spent_ns':c['host_spent_ns'],
                   'observed_overrun_ns':c['observed_host_cpu_overrun_ns'],'active_parent_unchanged':True})
    wall_policy={**POLICY,'max_total_wall_ms':6500}
    owner,head=create('wall-watchdog',small,wall_policy)
    staged=stage(owner,head,small,one,small_target);pending=owner.inspect()
    owner.raw.quality_validator=lambda _:time.sleep(10)
    code=error_code(lambda:owner.decide('wall-sleep',pending,decision(small,small_target)),{'E_WSP_COST_WALL'})
    wall_cost=owner.budget_status('stage');checkpoint('wall-watchdog',owner,'stage')
    require(wall_cost['status']=='unknown' and owner.inspect()['artifact']==head['artifact'],'wall timeout published')
    info={'database':str(out/'wall-watchdog.sqlite3'),'policy':wall_policy,'stage':'stage',
          'attempt_decision':True,'decision':decision(small,small_target)}
    save(out/'wall-reopen-info.json',info)
    p=subprocess.run([sys.executable,'-B','-E','-s',str(Path(__file__)),'--observe',str(out/'wall-reopen-info.json')],
                     capture_output=True,timeout=15)
    save(out/'wall-reopen.stdout',p.stdout);save(out/'wall-reopen.stderr',p.stderr)
    require(p.returncode==0,'expired cold observer failed')
    observed=json.loads(p.stdout)
    require(observed['budget']==wall_cost and observed['budget_after']==wall_cost,'cold restart changed spent budget')
    checks.append({'name':'actual-wall-watchdog-and-cold-refusal','code':code,
      'cold_code':observed['code'],'same_deadline':True,'active_parent_unchanged':True})
    info={'database':str(out/'abrupt-crash.sqlite3'),'policy':POLICY,'parent_hex':small.hex(),
          'lease':leases['buffer'],'marker':str(out/'abrupt-crash-marker.json')}
    save(out/'crash-info.json',info)
    p=subprocess.run([sys.executable,'-B','-E','-s',str(Path(__file__)),'--crash',str(out/'crash-info.json')],
                     capture_output=True,timeout=15)
    save(out/'crash.stdout',p.stdout);save(out/'crash.stderr',p.stderr)
    require(p.returncode==77,'abrupt fault did not reach fixed hook')
    owner=CostedF32Owner(out/'abrupt-crash.sqlite3',backend,quality_validator=quality,cost_contract=POLICY);owners.append(owner)
    current=owner.inspect();c=owner.budget_status('crash-original')
    require(c['phase']=='running' and c['host_reserved_ns']==POLICY['max_host_cpu_ms']*1000000
            and c['host_spent_ns']==0 and c['pages_charged']==1 and c['calls'][0]['outcome']=='intent',
            'abrupt crash was inferred zero or refunded')
    before=len(backend.log)
    code=error_code(lambda:owner.decide('after-crash',current,decision(small,small_target)),{'E_WSP_BUSY','E_WSP_COST_UNKNOWN','E_WSP_STAGE'})
    require(len(backend.log)==before,'abrupt crash replayed')
    checkpoint('abrupt-crash',owner,'crash-original')
    checks.append({'name':'actual-process-death-before-native-hook','child_exit_code':77,
       'native_dispatch_original_hook':False,'conservative_reserved_cpu_ns':c['native_cpu_charged_ns'],
       'remaining_host_reservation_ns':c['host_reserved_ns'],'observation_code':code,'new_native_calls':0})
    # Release remains an authoritative lease gate in the narrowed adapter.
    service.release_slot(leases['buffer'])
    owner,head=create('released-lease',small);before=len(backend.log)
    rejected=stage(owner,head,small,one,small_target)
    require(rejected['status']=='rejected' and rejected['code']=='E_HIA_LEASE' and len(backend.log)==before,'release gate bypassed')
    checks.append({'name':'released-original-lease','code':'E_HIA_LEASE','native_calls':0})
    service.release_slot(leases['scalar'])
    usage=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'schema':'hepta.wsp.cost-owner-qualification.v2','completed':True,'checks':checks,'policy':POLICY,
      'compiler_commit':COMPILER,'installation':ids,'sources':json.loads((HERE/'SOURCE_MANIFEST.json').read_bytes()),
      'known_native_function_calls':sum(x['native_calls'] for x in backend.log if type(x.get('native_calls')) is int),
      'native_invocations_with_unknown_call_count':sum(type(x.get('native_calls')) is not int for x in backend.log),
      'native_subprocess_reports':len(backend.log),'wall_seconds':time.monotonic()-started,
      'parent_cpu_seconds':time.process_time()-cpu,'children_user_seconds':usage.ru_utime,'children_system_seconds':usage.ru_stime,
      'model_forward_calls':0,'production_changed':False,'default_route_changed':False,
      'scope':'synchronous Linux main-thread host cost ownership plus narrower original native children; no claim of zero scheduler granularity or global campaign cost cap'}
    save(out/'INVOCATIONS.private.json',backend.log);save(out/'RESULT.json',result)
    for owner in owners:owner.close()
    service.close()
    print(wire({k:result[k] for k in ('completed','known_native_function_calls','native_invocations_with_unknown_call_count',
      'native_subprocess_reports','wall_seconds','parent_cpu_seconds','children_user_seconds','children_system_seconds')}).decode())

if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--observe':child_observe(sys.argv[2])
    elif len(sys.argv)==3 and sys.argv[1]=='--crash':child_crash(sys.argv[2])
    else:main()
