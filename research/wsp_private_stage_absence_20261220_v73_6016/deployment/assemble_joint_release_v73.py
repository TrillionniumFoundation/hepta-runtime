"""Freeze reviewed V73 sources. No installed paths, provider or science calls."""
from pathlib import Path
import argparse,ast,copy,hashlib,importlib.util,json,sys
ROOT=Path(__file__).resolve().parents[1]
V72=ROOT.parent/'wsp_public_ml_v72/source'
SOURCE=ROOT/'source';ROUTER=ROOT/'router_integration/source';CONTROL=ROOT/'integration/control'
OLD_MAP_SHA='b645a8ae36fd5349c44b6a5e8d890436077849b0b55a5e5d4b928b52c7fe98dd'
OLD_MANIFEST_SHA='9633518eae7af18c4b4b22aecbf930c2ad521d88dede61423c6cbc88303157be'
PUBLISHER_SHA='646e4d780c5df41f89375ffde5d4188dbf561a2894002e8423e674a4ae767ecf'
CLI_RESULT_SHA='35f5920a8d8075e68274ab10d337895ba6c903f939d393c85cfc501205e2c19e'
NEW_NAMES={'manage_colab.py','stage_absence_backend.py','stage_absence_contract.py','stage_absence_control.py','stage_absence_router.py'}
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def read(p,expected=None,size=None):
    b=p.read_bytes();assert expected is None or sha(b)==expected,str(p)
    assert size is None or len(b)==size,str(p)
    return b
def pin(p):
    b=read(p);return {'source':str(p.relative_to(ROOT)),'bytes':len(b),'sha256':sha(b)}
def fresh(p,b):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb')as f:f.write(b)
    assert p.read_bytes()==b
def main():
    parser=argparse.ArgumentParser(allow_abbrev=False);parser.add_argument('--h-review-sha256',required=True)
    args=parser.parse_args()
    ready=json.loads(read(ROOT/'READY_FOR_ROOT_REVIEW.json',args.h_review_sha256))
    ready_files={i['path']:i for i in ready['files']}
    assert len(ready_files)==len(ready['files'])
    for rel,i in ready_files.items():
        p=Path(rel);assert not p.is_absolute() and '..' not in p.parts
        read(ROOT/p,i['sha256'],i['bytes'])
    assert all('source/'+n in ready_files for n in NEW_NAMES)
    result_path=ROOT/'qualification_v1/RESULT.json';assert 'qualification_v1/RESULT.json' in ready_files
    result=json.loads(read(result_path))
    assert result['schema']=='hepta-private-stage-absence-finite-functional-qualification-v1'
    assert result['success'] is True and result['tests_run']==20
    assert result['errors']==result['failures']==result['live_provider_calls']==result['scientific_executions']==result['installed_writes']==result['production_ledger_writes']==0
    assert result['input_and_source_unchanged'] is True and result['fault_or_crash_injection'] is False
    qualified=json.loads(read(ROOT/'qualification_v1/SOURCE_INPUT_MANIFEST.json'))
    assert sha(canonical(qualified))==result['source_and_input_manifest_sha256']
    for rel,i in qualified.items():read(ROOT/rel,i['sha256'],i['bytes'])
    read(ROOT/'qualify_absence.py',result['test_source_sha256'])
    for n in NEW_NAMES:
        q='qualification_closure/'+('router/' if n=='stage_absence_router.py' else 'control/')+n
        i=qualified[q];read(SOURCE/n,i['sha256'],i['bytes'])
    cli_result_path=ROOT/'router_integration/qualification_cli_v1/RESULT.json'
    cli_result=json.loads(read(cli_result_path,CLI_RESULT_SHA))
    assert cli_result['success'] is True and cli_result['tests_run']==7
    assert cli_result['errors']==cli_result['failures']==cli_result['real_store_constructors']==cli_result['actual_retirement_calls']==cli_result['provider_calls']==cli_result['scientific_calls']==cli_result['installed_writes']==0
    assert cli_result['all_frozen_source_files_unchanged'] is True
    read(ROOT/'router_integration/qualify_cli_interface_v73.py',cli_result['test_source_sha256'])
    for n,h in cli_result['source_sha256'].items():
        read(ROUTER/n,h);assert qualified['qualification_closure/router/'+n]['sha256']==h
    prior=json.loads(read(V72/'deployment/RELEASE_MANIFEST_FROZEN.json',OLD_MANIFEST_SHA))
    for role,items in prior['releases'].items():
        for n,i in items.items():read(V72/i['source'],i['sha256'],i['bytes'])
    old=json.loads(read(ROOT/'review/PRIOR_RELEASE_MAP.private.json',OLD_MAP_SHA))
    assert old['job_registry']['current']=='public-ml-workfiles-v1' and len(old['job_registry']['releases'])==11
    read(ROOT/'deployment/publish_private_stage_absence_v73.py',PUBLISHER_SHA)
    read(ROOT/'integration/hepta-compute','65b336215ba3c0a6745e6a961912ebd2538a7c867a70c55a6443b35a0993bbb8')
    read(ROUTER/'bootstrap_fixed.py','98966e1cc0108aa6236c713430e9892246f540d77d9f4d77fa363d80d540cac9')
    for n,i in prior['releases']['router'].items():
        if n not in {'hepta_compute_base.py','hepta_compute_adoption.py','bootstrap_fixed.py'}:read(ROUTER/n,i['sha256'],i['bytes'])
    assert not CONTROL.exists()
    assert not (ROOT/'integration/RELEASE_MAP_FROZEN.private.json').exists()
    assert not (ROOT/'deployment/RELEASE_MANIFEST_FROZEN.json').exists()
    for n in {'stage_absence_router.py','stage_absence_contract.py','stage_failure_evidence.py','stage_phase_receipts.py'}:assert not (ROUTER/n).exists()
    for n,i in prior['releases']['control'].items():
        body=read(SOURCE/n) if n=='manage_colab.py' else read(V72/i['source'],i['sha256'],i['bytes'])
        fresh(CONTROL/n,body)
    for n in ('stage_absence_backend.py','stage_absence_contract.py','stage_absence_control.py'):fresh(CONTROL/n,read(SOURCE/n))
    for n in ('stage_absence_router.py','stage_absence_contract.py'):fresh(ROUTER/n,read(SOURCE/n))
    for n in ('stage_failure_evidence.py','stage_phase_receipts.py'):fresh(ROUTER/n,read(CONTROL/n))
    assert len(list(CONTROL.glob('*.py')))==22
    router_names={str(p.relative_to(ROUTER))for p in ROUTER.rglob('*')if p.is_file()};assert len(router_names)==23
    required=router_names-{'bootstrap_fixed.py','runtime-files.json'}
    main_node=next(n for n in ast.parse(read(ROUTER/'bootstrap_fixed.py')).body if isinstance(n,ast.FunctionDef)and n.name=='main')
    literals=[n.value for n in ast.walk(main_node)if isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='required'for t in n.targets)]
    assert len(literals)==1 and ast.literal_eval(literals[0])==required
    router_manifest={'schema':'hepta-kaggle-adoption-runtime-files-v1','files':{n:sha(read(ROUTER/n))for n in sorted(required)}}
    (ROUTER/'runtime-files.json').write_text(json.dumps(router_manifest,sort_keys=True,indent=2)+'\n')
    candidate=copy.deepcopy(old);control=candidate['control']
    control.update(label='public-ml-stage-absence-control-v1',directory='/home/qian-qi/.hepta-colab-releases/public-ml-stage-absence-control-v1',files={p.name:sha(read(p))for p in sorted(CONTROL.glob('*.py'))})
    control['sha256']=sha(b'hepta.colab.control-closure.v1\0'+canonical({k:v for k,v in control.items()if k!='sha256'}))
    assert candidate['job_registry']==old['job_registry']
    spec=importlib.util.spec_from_file_location('_v73_frozen_dispatcher_check',CONTROL/'release_dispatcher.py')
    module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
    before_binding=module._routing_map(old);after_binding=module._routing_map(candidate)
    assert before_binding[:3]==after_binding[:3] and after_binding[3]==control
    map_path=ROOT/'integration/RELEASE_MAP_FROZEN.private.json';fresh(map_path,canonical(candidate)+b'\n')
    roles={'control':{p.name:pin(p)for p in sorted(CONTROL.glob('*.py'))},'router':{n:pin(ROUTER/n)for n in sorted(router_names)}}
    manifest={'schema':'hepta-private-stage-absence-additive-release-v73','status':'FROZEN_SOURCE_AND_OFFLINE_QUALIFIED','releases':roles,'release_map':pin(map_path),'cli':pin(ROOT/'integration/hepta-compute'),'prior_v72_manifest_sha256':OLD_MANIFEST_SHA,'prior_release_map_sha256':OLD_MAP_SHA,'publisher_sha256':PUBLISHER_SHA,'source_review_sha256':args.h_review_sha256,'qualification':{'absence':pin(result_path),'cli':pin(cli_result_path),'absence_protocol':pin(ROOT/'QUALIFICATION_PROTOCOL.json'),'cases_passed':27,'scientific_calls':0,'live_provider_calls':0},'all_11_scientific_job_descriptors_and_current_unchanged':True,'existing_dispatcher_schema_validation_succeeded':True,'installed_mutations_during_assembly':0,'new_scientific_calls_during_assembly':0,'combined_two_pointer_activation_is_atomic':False,'prior_runtime_git_head':'761a219347f2be01f068a245e633f12b8f0ed479'}
    path=ROOT/'deployment/RELEASE_MANIFEST_FROZEN.json';fresh(path,canonical(manifest)+b'\n')
    report={'status':manifest['status'],'manifest':pin(path),'release_map':pin(map_path),'control_identity':control['sha256'],'roles':{k:len(v)for k,v in roles.items()},'new_source_files':45,'cases_passed':27,'old_registry_identical':True,'new_installed_changes':0}
    fresh(ROOT/'deployment/ASSEMBLY_RESULT.json',canonical(report)+b'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
