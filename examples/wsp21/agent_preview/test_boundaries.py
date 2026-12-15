"""Cross-boundary fixtures only; no repeated native tensor qualification."""
import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile
from types import ModuleType

from . import runner
from .runner import PROFILE_SHA, SOURCE_SHA, digest, run

ROOT = Path(__file__).resolve().parent
VALIDATOR = '''
from hashlib import sha256
import json
from pathlib import Path
import struct
MODE={mode!r}
MODIFY_PATH={modify_path!r}
def exact_words(body):
    for (q,) in struct.iter_unpack('<I',body[472:]):
        e=(q>>23)&255;m=q&((1<<23)-1)
        assert e<255
        n=m if e==0 else ((1<<23)|m)<<(e-1)
        yield -n if q>>31 else n
def evaluate(snapshot,context):
    source=context['source_bytes']
    pairs=list(zip(exact_words(source),exact_words(snapshot),strict=True))
    parent=sum(p*p for p,c in pairs);delta=sum((c-p)**2 for p,c in pairs)
    changed=sum(a!=b for a,b in zip(struct.iter_unpack('<I',source[472:]),struct.iter_unpack('<I',snapshot[472:]),strict=True))
    data=json.loads(context['inputs']['dataset'])
    result={{'schema':'hepta.wsp21.agent-validator-receipt.v1',
             'candidate_sha256':sha256(snapshot).hexdigest(),'source_sha256':sha256(source).hexdigest(),
             'input_sha256':{{k:sha256(v).hexdigest() for k,v in context['inputs'].items()}},
             'budget_kind':'raw_parameter_fixture_norm','norm_scale_power':298,
             'norms':{{'parameter_image':{{'parent_squared_scaled':str(parent),'delta_squared_scaled':str(delta)}}}},
             'quality':{{'metric':'synthetic_changed_word_count','dataset_sha256':sha256(context['inputs']['dataset']).hexdigest(),
                        'count':data['count'],'baseline':0,'candidate':changed}}}}
    if MODE=='raise':raise RuntimeError('PRIVATE_DETAIL_MUST_NOT_BE_PUBLISHED')
    if MODE=='nan':result['quality']['candidate']=float('nan')
    if MODE=='missing':del result['quality']['candidate']
    if MODE=='wrong_snapshot':result['candidate_sha256']='0'*64
    if MODE=='mutate_context':context['goal']['minimum_improvement']=0
    if MODE=='modify_source':Path(MODIFY_PATH).write_bytes(b'x'+source[1:])
    if MODE in ('necessary_fail','necessary_pass'):
        result['schema']='hepta.wsp21.agent-validator-necessary-rejection.v1'
        del result['quality']
    return result
'''

def encode(value):
    return (json.dumps(value,sort_keys=True,allow_nan=False)+'\n').encode()

def fixture(folder,source_bytes,mode='good',minimum=1,global_denominator=400):
    folder=Path(folder)
    source_path,candidate_path=folder/'source.safetensors',folder/'candidate.safetensors'
    source_path.write_bytes(source_bytes)
    image=bytearray(source_bytes);image[472+4*1610]^=1
    candidate_path.write_bytes(image)
    validator_path=folder/'validator.py'
    validator_body=VALIDATOR.format(mode=mode,modify_path=str(source_path) if mode=='modify_source' else '').encode()
    validator_path.write_bytes(validator_body)
    data=encode({'count':2379,'scope':'synthetic-contract-fixture'})
    data_path=folder/'dataset.json';data_path.write_bytes(data)
    budget={'kind':'raw_parameter_fixture_norm','layers':['parameter_image'],'norm_scale_power':298,
            'layer_denominator':200,'global_denominator':global_denominator,'maximum_changed_words':1}
    goal={'metric':'synthetic_changed_word_count','dataset_sha256':digest(data),'count':2379,
          'direction':'maximize','minimum_improvement':minimum,'strict':False}
    if mode in ('necessary_fail','necessary_pass'):
        goal={'mode':'unavailable','reason':'necessary-constraint fixture; quality is not computed'}
    if mode=='necessary_fail':budget['layer_denominator']=10**30
    trust={'schema':'hepta.wsp21.agent-preview-trust.v1','source_sha256':SOURCE_SHA,
           'parameter_profile_sha256':PROFILE_SHA,'validator_sha256':digest(validator_body),
           'input_identities':{'dataset':{'sha256':digest(data),'maximum_bytes':1024}},
           'allowed_selection':{'model.scorer.3.A':[0]},'budget':budget,'goal':goal,
           'validation_scope':'synthetic_contract_fixture_only_not_model_quality_or_actual_profile_admission'}
    trust_bytes=encode(trust)
    plan={'schema':'hepta.wsp21.agent-preview-plan.v1','trust_sha256':digest(trust_bytes),
          'source_sha256':SOURCE_SHA,'candidate_sha256':digest(bytes(image)),
          'parameter_profile_sha256':PROFILE_SHA,'validator_sha256':digest(validator_body),
          'input_identities':trust['input_identities'],'selection':{'model.scorer.3.A':[0]},
          'budget':budget,'goal':goal}
    return trust_bytes,plan,{'source_path':source_path,'candidate_path':candidate_path,
                             'validator_path':validator_path,'input_paths':{'dataset':data_path}}

def main(runtime,source):
    if sys.flags.optimize:
        raise RuntimeError('qualification requires Python optimization disabled')
    source_bytes=Path(source).read_bytes();assert digest(source_bytes)==SOURCE_SHA
    outcomes=[];example=None
    cases=[('good','good',1,400),('agent_claims_do_not_override_goal','good',2,400),
           ('global_budget_recomputed','good',1,10**30),('wrong_candidate_identity','good',1,400),
           ('wrong_validator_identity','good',1,400),('validator_exception','raise',1,400),
           ('agent_rewrites_goal','good',1,400),('agent_expands_mask','good',1,400),
           ('nan_receipt','nan',1,400),('missing_receipt_field','missing',1,400),
           ('wrong_observed_snapshot','wrong_snapshot',1,400),('immutable_context','mutate_context',1,400),
           ('validator_modifies_source_copy','modify_source',1,400),('stale_module_cache_ignored','good',1,400),
           ('runtime_path_changes_after_snapshot','good',1,400)]
    cases.extend([('necessary_constraint_veto','necessary_fail',1,400),
                  ('partial_pass_never_accepts','necessary_pass',1,400)])
    for name,mode,minimum,global_denominator in cases:
        with tempfile.TemporaryDirectory(prefix='w21-agent-test-') as folder:
            trust,plan,paths=fixture(folder,source_bytes,mode,minimum,global_denominator)
            if name=='agent_claims_do_not_override_goal':plan['claims']={'quality_improvement':10**99,'full_norm_pass':True}
            if name=='wrong_candidate_identity':plan['candidate_sha256']='0'*64
            if name=='agent_rewrites_goal':plan['goal']['minimum_improvement']=0
            if name=='agent_expands_mask':plan['selection']['model.scorer.3.A']=[0,1]
            if name=='wrong_validator_identity':paths['validator_path'].write_bytes(paths['validator_path'].read_bytes()+b'\n# changed\n')
            cache_name='examples.wsp21.tensor_preview.preview';prior=sys.modules.get(cache_name)
            if name=='stale_module_cache_ignored':
                poison=ModuleType(cache_name)
                def cannot_use(*args,**kwargs):raise AssertionError('STALE_MODULE_USED')
                poison.Preview=cannot_use;sys.modules[cache_name]=poison
            runtime_used=runtime;original_loader=runner.runtime_snapshot
            if name=='runtime_path_changes_after_snapshot':
                runtime_used=Path(folder)/'runtime'
                original=Path(runtime)/'examples/wsp21/tensor_preview'
                mutable=runtime_used/'examples/wsp21/tensor_preview'
                shutil.copytree(original,mutable)
                def change_after_snapshot(path):
                    loaded=original_loader(path)
                    (mutable/'target/build.json').write_bytes(b'{}')
                    (mutable/'target/f32.so').write_bytes(b'not a library')
                    return loaded
                runner.runtime_snapshot=change_after_snapshot
            try:audit=run(encode(plan),trust,digest(trust),runtime=runtime_used,**paths)
            finally:
                runner.runtime_snapshot=original_loader
                if name=='stale_module_cache_ignored':
                    if prior is None:sys.modules.pop(cache_name,None)
                    else:sys.modules[cache_name]=prior
            expected=name in ('good','stale_module_cache_ignored','runtime_path_changes_after_snapshot')
            assert audit['candidate_admissible'] is expected,(name,audit)
            assert audit['proposed'] is expected and not audit['production_admitted'] and not audit['deployment_performed']
            if (name.startswith('wrong_') and name!='wrong_observed_snapshot') or name in ('agent_rewrites_goal','agent_expands_mask'):
                assert not audit['validator_called'] and audit.get('private_applications',0)==0
            else:assert audit['validator_called'] and audit['private_applications']==1 and audit['private_restored']
            source_same=paths['source_path'].read_bytes()==source_bytes
            if mode=='modify_source':assert audit['preview_invalid'] and not audit['source_file_unchanged'] and not source_same and audit['outcome']=='source_changed'
            else:assert source_same and audit.get('source_file_unchanged',True)
            assert 'PRIVATE_DETAIL_MUST_NOT_BE_PUBLISHED' not in json.dumps(audit)
            if name=='agent_claims_do_not_override_goal':assert not audit['goal_pass'] and not audit['agent_claims_used_for_decision']
            if name=='global_budget_recomputed':assert not audit['global_budget_pass']
            if name=='necessary_constraint_veto':
                assert audit['decision_scope']=='necessary_constraint_rejection'
                assert audit['global_budget_pass'] is None and audit['goal_pass'] is None
                assert audit['layer_budget_pass']=={'parameter_image':False}
            if name=='good':
                example=audit
                assert audit['validator_snapshot_sha256']==plan['candidate_sha256']
                assert audit['validator_metrics']['quality']['candidate']==1
            outcomes.append({'name':name,'passed':True,'candidate_admissible':audit['candidate_admissible'],
                             'validator_called':audit['validator_called'],'private_restored':audit.get('private_restored'),
                             'source_file_unchanged':source_same})
    assert Path(source).read_bytes()==source_bytes
    report={'schema':'hepta.wsp21.agent-preview-boundary-tests.v1','passed':True,'cases':outcomes,
            'actual_source_unchanged':True,'source_sha256':SOURCE_SHA,
            'scope':'Contract fixtures using one-ULP private images and synthetic raw-parameter norm/changed-word objective. No real model quality or full effective-parent norm claim.',
            'sources_sha256':{name:digest((ROOT/name).read_bytes()) for name in ('runner.py','test_boundaries.py')}}
    (ROOT/'qualification.json').write_text(json.dumps(report,indent=2)+'\n')
    (ROOT/'fixture_audit.json').write_text(json.dumps(example,indent=2)+'\n')
    print(json.dumps(report,indent=2))

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--runtime',type=Path,required=True);parser.add_argument('--source',type=Path,required=True)
    args=parser.parse_args();main(args.runtime,args.source)
