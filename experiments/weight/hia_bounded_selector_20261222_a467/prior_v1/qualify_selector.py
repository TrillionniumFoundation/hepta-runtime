# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Real emitted HIA selection, independent holdouts and full-owner rejection recovery."""
import json,os,resource,struct,subprocess,sys,time,traceback
from pathlib import Path
from hashlib import sha256
from selector_codegen import TARGET,generate
from selector_reference import fixtures,MAX_EXTENT,pack,candidate
from selector_owner import NativeSelector
from qualify import COMPILER,Worker,require,save,pin
from owner_metadata_v2 import OwnerRejected,wire
from leased_backend import LeasedBackend
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent/'worker_source'

def main():
    start=time.monotonic();cpu=time.process_time()
    out=HERE/'run';out.mkdir(mode=0o700);inputs=out/'inputs';inputs.mkdir()
    sys.path.insert(0,str(ROOT))
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session,ToolClient,json_bytes
    require(subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()==COMPILER,'compiler changed')
    ids=installation_manifest()
    source=generate();save(HERE/'selector.hepta',source.encode())
    cases=fixtures()
    files={p.name:pin(p.read_bytes()) for p in HERE.iterdir() if p.is_file()}
    save(out/'FROZEN_PROTOCOL.json',{'schema':'hepta.wsp.native-selector-protocol.v1','compiler':COMPILER,'installation':ids,
      'sources':files,'max_candidates':32,'max_edit_records':8192,'max_domains':32,'max_tensor_words':1048576,
      'selection_order':['ndu_lower_bound descending','risk_upper_bound ascending','edit_count ascending','id ascending'],
      'fixture_count':len(cases),'fixed_seed':46720261222,'fixed_input_metrics_not_native_model_evaluation':True,
      'model_forward_calls':0,'production_changes':False,'default_route_changed':False})
    frozen=out/'fixtures';frozen.mkdir()
    fixture_manifest=[]
    for i,c in enumerate(cases):
        p=frozen/('%03d'%i)
        fixture_manifest.append({'name':c['name'],'input':save(p.with_suffix('.input.bin'),c['raw']),
         'expected':save(p.with_suffix('.expected.bin'),c['expected']),'extent':c['extent'],'status':c['expected_status']})
    save(out/'FIXTURES.json',fixture_manifest)
    worker=Worker(ROOT,out,inputs,ids)
    class PathSession(Session):
        def artifact(self,content):
            text=content if type(content) is str else json_bytes(content).decode()
            raw=text.encode()
            if len(raw)<=32768:return super().artifact(content)
            require(len(raw)<=1048576,'qualification artifact cap')
            p=inputs/(sha256(raw).hexdigest()+'.json')
            if p.exists():require(p.read_bytes()==raw,'input path changed')
            else:save(p,raw)
            return self.client.result('hia_artifact',self.arguments(context=False,artifact_profile=self.profiles['artifact'],
              source={'kind':'path','path':str(p),'expected_sha256':sha256(raw).hexdigest(),'max_bytes':1048576}))['artifact']
    session=PathSession(ToolClient(worker.call),prefix='wsp-native-selector-a467')
    qualification_names={'best-ndu','empty-batch','all-infeasible','negative-ndu','tie-risk','tie-count','tie-id',
      'signed-zero-tie','threshold-equality','protected-coordinate','disabled-protection-ablation','late-protected',
      'invalid-duplicate-id','wrong-magic','threshold-nan','short-header'}
    qualified=[c for c in cases if c['name'] in qualification_names]
    require(len(qualified)==16,'fixed admission case set changed')
    workload={'schema':'hepta.hia.agent.workload.v2','foreign_buffer_exports':[{'function':TARGET,'max_buffer_bytes':MAX_EXTENT}],
      'cases':[{'function':TARGET,'arguments':[{'bytes_hex':c['raw'].hex()},{'byte_length':c['extent'],'fill_byte':165}],
       'expected':{'status':'returned','values':[c['expected_status']]}} for c in qualified],
      'warmup_iterations':0,'repetitions':1}
    session.freeze(workload,budget={'max_total_wall_ms':120000})
    baseline=session.import_program(source,format='hia-asm.v1')
    candidate_art=session.import_program(source,format='hia-asm.v1')
    checked=session.verify(candidate_art);base_build=session.emit(baseline)
    build=session.emit(candidate_art,receipts=[checked['verification_receipt']])
    encoding=session.encoding(candidate_art,build)
    require(encoding['checks'][0]['status']=='proved','native encoding not proved')
    receipts=[checked['verification_receipt'],encoding['verification_receipt']]
    evaluated=session.evaluate(base_build,build,receipts=receipts)
    require(evaluated['outcome']=='unchanged' and evaluated['planned_workload_complete'],'native/VM qualification failed')
    slot='wsp-bounded-selector/20261222-a467/v1'
    adopted=session.client.result('hia_adopt',session.arguments(target_slot=slot,expected_current={'generation':'0','epoch':'0'},
        candidate_artifact=build['native_artifact'],evaluation_receipt=evaluated['evaluation_receipt'],verification_receipts=receipts))
    service=HIAAgentService(worker.state,artifact_roots=(inputs,));backend=LeasedBackend(service)
    lease=service.acquire_slot(slot);require(lease['generation']=='1','new code slot generation')
    selector=NativeSelector(backend,lease);checks=[];selected_reports={}
    for i,c in enumerate(cases):
        result,actual=selector.select(c['raw'],c['extent'])
        save(frozen/('%03d.actual.bin'%i),actual)
        require(actual==c['expected'] and result['status']==c['expected_status'],'native/reference mismatch '+c['name'])
        if result['selected'] is not None:
            expected=c['reference']['selected']
            require(result['selected']=={k:expected[k] for k in ('id','ordinal','count','start')},'selection binding '+c['name'])
            require(result['inverse']==[list(x) for x in c['reference']['inverse']],'inverse mismatch '+c['name'])
        selected_reports[c['name']]=result
        checks.append({'name':c['name'],'status':result['status'],'selected':result['selected'],'inverse_count':len(result['inverse']),
            'output_sha256':result['output_sha256'],'input_sha256':result['input_sha256'],'native':True})
    for k in range(16):
        a=selected_reports['heldout-random-'+str(k)];b=selected_reports['heldout-reversed-'+str(k)]
        require((a['selected'] or {}).get('id')==(b['selected'] or {}).get('id'),'order-dependent candidate ID')
    require(selected_reports['protected-coordinate']['selected']['id']==4,'protected edit selected')
    require(selected_reports['disabled-protection-ablation']['selected']['id']==2,'domain ablation did not change winner')
    # Execute the native-selected frozen inverse references through the costed raw owner.
    prior=HERE.parent/'f32-paged-owner-v3/run'
    costroot=HERE.parent/'f32-cost-owner-v6-r2'
    expected=json.loads((costroot/'SOURCE_MANIFEST.json').read_bytes())
    for name in ('bounded_backend.py','cost_owner.py'):
        require(pin((costroot/name).read_bytes())==expected[name],'costed owner source changed')
    sys.path.insert(0,str(costroot))
    from bounded_backend import BudgetBackend
    from cost_owner import CostedF32Owner
    page_service=HIAAgentService(prior/'hia-state',artifact_roots=(prior/'inputs',))
    page_backend=BudgetBackend(page_service);page_lease=page_service.acquire_slot('wsp-f32-pages/20261222-a467/buffer')
    parent=struct.pack('<147I',*([0x3f800000]*147))
    plan=selected_reports['protected-coordinate']
    edits=[[coord,0x3f800000,0x3f800001] for coord,index in plan['inverse']]
    changed=bytearray(parent)
    for coord,old,new in edits:struct.pack_into('<I',changed,coord*4,new)
    changed=bytes(changed)
    rejectraw=wire({'schema':'hepta.wsp.native-selection-rejection-fixture.v1','parent_sha256':pin(parent)['sha256'],
       'candidate_sha256':pin(changed)['sha256'],'accepted':False,'evaluation_complete':True,'scientific_quality_claim':False})
    def validator(raw):
        require(raw==rejectraw,'untrusted quality fixture')
        return json.loads(raw)
    policy={'schema':'hepta.wsp.transaction-cost-contract.v2','max_pages':2,'max_native_calls':2,'max_total_cpu_ms':8000,
      'max_host_cpu_ms':5000,'max_total_wall_ms':20000,'per_page_wall_ms':500,'cleanup_reserve_ms':5000,'host_cleanup_cpu_ms':10}
    owner=CostedF32Owner(out/'selection.sqlite3',page_backend,quality_validator=validator,cost_contract=policy)
    artifact=page_backend.put(parent,'wsp-selector-owner-parent',{})
    head=owner.initialize(artifact,{'dtype':'f32le','shape':[147],'tensor_name':'synthetic.selection-only','initial_sha256':artifact['sha256'],
       'inference_representation':'synthetic_raw_tensor','inference_equivalence_attested':False,
       'planner_input_sha256':plan['input_sha256'],'planner_native_artifact':lease['artifact']})
    staged=owner.stage('native-selected-stage',head,page_lease,edits,candidate_sha256=pin(changed)['sha256'],mode='buffer')
    require(staged['status']=='staged' and owner.inspect()['artifact']==head['artifact'],'candidate prefix published')
    decision=page_backend.put(rejectraw,'wsp-native-selected-reject',{})
    rolled=owner.decide('native-selected-reject',staged['head'],decision)
    require(rolled['complete_parent_restored'] and owner.read(rolled['head']['artifact'])==parent,'whole selected owner did not restore')
    owner_receipt={'stage':staged,'rollback':rolled,'cost':owner.budget_status('native-selected-stage'),
      'native_inverse_references_source':plan['invocation'],'quality_rejected':True,'scientific_adoption':False}
    save(out/'OWNER_REJECTION_RECOVERY.private.json',owner_receipt)
    owner.close();page_service.release_slot(page_lease)
    # Future code acquisition rolls back; this original lease remains exact.
    rollback=session.client.result('hia_rollback',session.arguments(target_slot=slot,expected_current=adopted['current'],
       retained_generation='0',reason='isolated native selector lease retention qualification'))
    after=service.acquire_slot(slot);require(after['generation']=='0','future acquisition did not observe rollback')
    again,actual=selector.select(cases[0]['raw'],cases[0]['extent'])
    require(actual==cases[0]['expected'] and again['lease']==lease,'retained original selector lease changed')
    service.release_slot(after);service.release_slot(lease)
    before=len(backend.log)
    try:selector.select(cases[0]['raw'],cases[0]['extent']);raise AssertionError('released selector lease invoked')
    except OwnerRejected as e:require(e.code=='E_HIA_LEASE','wrong released lease refusal')
    require(len(backend.log)==before,'released lease added native report')
    child=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'schema':'hepta.wsp.native-selector-qualification.v1','completed':True,'compiler_commit':COMPILER,
      'installation':ids,'sources':files,'native_artifact':build['native_artifact'],'encoding':encoding,'admission_evaluation':evaluated,
      'admission_case_count':len(qualified),'heldout_and_boundary_case_count':len(cases),'cases':checks,
      'selector_native_invocations':len(backend.log),'owner_native_invocations':len(page_backend.log),
      'owner_full_parent_restored':True,'original_lease_survives_code_rollback':True,'released_lease_refused':True,
      'host_reference_ranked_for_verification_only':True,'metrics_computed_by_native':False,
      'all_planner_or_quality_native':False,'model_forward_calls':0,'new_training_steps':0,'production_changed':False,
      'default_route_changed':False,'wall_seconds':time.monotonic()-start,'parent_cpu_seconds':time.process_time()-cpu,
      'children_user_seconds':child.ru_utime,'children_system_seconds':child.ru_stime}
    save(out/'RESULT.json',result);save(out/'SELECTOR_INVOCATIONS.private.json',backend.log)
    save(out/'OWNER_INVOCATIONS.private.json',page_backend.log);save(out/'CODE_ROLLBACK.json',rollback)
    print(wire({k:result[k] for k in ('completed','heldout_and_boundary_case_count','selector_native_invocations','owner_native_invocations',
         'wall_seconds','parent_cpu_seconds','children_user_seconds','children_system_seconds')}).decode(),flush=True)
if __name__=='__main__':
    try:main()
    except BaseException as e:
        p=HERE/'FAILURE.json'
        if not p.exists():save(p,{'type':type(e).__name__,'message':str(e),'traceback':traceback.format_exc(),'success_claim':False})
        raise
