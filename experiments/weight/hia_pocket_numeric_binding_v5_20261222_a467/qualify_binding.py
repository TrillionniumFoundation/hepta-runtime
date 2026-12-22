# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Original A11 binding plus actual retained-v9 parent-word rejection and inverse."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import json,resource,struct,subprocess,sys,time
from numeric_binding import Pins,PinnedNumericalQualification,NumericBindingRejected
from owner_metadata_v2 import OwnerRejected,wire
from paged_owner import PagedF32Owner
from leased_backend import LeasedBackend
from qualify import require,pin,save,expected_error,COMPILER

HERE=Path(__file__).resolve().parent
BASE=HERE.parent
POCKET=Path('/home/qian-qi/wsp-scorer1-a467-20261222-a11-numeric-v1')
SNAP=Path('/home/qian-qi/wsp-scorer1-a467-20261222-a7-rog/run/payload/snapshot')
PINS=Pins('232e6c1db72d8761bf164a638ed58730b89bf4004d2c214a6dad50277b981a14',
 '7bccaf3b803cc7b9d39242647e03ad7bc0478be5c75f9f37deec1c5fb9640741',
 '794a6753164b3f880d1b88fae724f863b424dc18feeff88f8b939a5f24135597',
 '7033ea5df5bfea4f6a69d99503433fa3827c4ce3c847082b75571737e01d2c5b',
 (('factor_numeric_v1.py','42722ccfe6c415eeee82c675a0f8ca03ab5d45210663e909ddd1c9e5af0166db'),
  ('resident_numeric_v1.py','4803a0ebf6c0a92e9735774eb01b9c0e73564309867bb969834ad857526528a6')))

def main():
    start=time.monotonic();cpu=time.process_time()
    out=HERE/'run';out.mkdir(mode=0o700)
    desc=(POCKET/'NUMERIC_CONTRACT_DESCRIPTOR.json').read_bytes()
    receipt=(POCKET/'run/numeric_guard_qualification.private.json').read_bytes()
    sources={n:(POCKET/n).read_bytes() for n,h in PINS.implementation_sha256}
    checks=[]
    def bad(label,fn,code):
        try:fn();raise AssertionError('expected rejection '+label)
        except NumericBindingRejected as e:require(e.code==code,'wrong rejection '+label)
        checks.append({'name':label,'code':code,'native_calls':0})
    load=lambda d=desc,r=receipt,s=sources,p=PINS:PinnedNumericalQualification.load(d,r,s,p)
    q=load()
    bad('descriptor_byte_pin',lambda:load(d=desc+b' '),'E_NUMERIC_PIN')
    bad('receipt_byte_pin',lambda:load(r=receipt+b' '),'E_NUMERIC_PIN')
    bad('canonical_descriptor_id',lambda:load(p=replace(PINS,contract_id='0'*64)),'E_NUMERIC_ID')
    bad('complete_anchor_id',lambda:load(p=replace(PINS,numeric_parent_anchor_id='0'*64)),'E_NUMERIC_ANCHOR_ID')
    changed=dict(sources);changed['factor_numeric_v1.py']+=b'\n'
    bad('implementation_byte_pin',lambda:load(s=changed),'E_NUMERIC_SOURCE_PIN')
    bad('mutable_descriptor_alias',lambda:load(d=bytearray(desc)),'E_NUMERIC_INPUT')
    actual=b''.join((SNAP/('parent_scorer_1.part%02d.f32le'%i)).read_bytes() for i in range(3))
    rows=(SNAP/'base_scorer_1_rows.part00.f32le').read_bytes()
    require(pin(rows)=={'bytes':12288,'sha256':'a2ade4eb770e6b4a653706d6d2ba0a7e22b5979b113547a1d64e660816e15951'},'base rows changed')
    actual_base=rows+actual[len(rows):]
    binding=q.tensor_binding('scorer.1',actual)
    bad('base_cannot_replace_parent',lambda:q.tensor_binding('scorer.1',actual_base),'E_NUMERIC_ANCHOR')
    alias=deepcopy(binding);alias['numeric_contract_id']='wrong';alias['shape'][0]=1
    require(q.tensor_binding('scorer.1',actual)==binding,'binding output aliases retained qualification')
    checks.append({'name':'binding_output_alias_isolated','native_calls':0})
    root=BASE/'worker_source';prior=BASE/'f32-paged-owner-v3/run'
    sys.path.insert(0,str(root))
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    require(subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()==COMPILER,'compiler changed')
    original=json.loads((prior/'RESULT.json').read_bytes())
    require(original['completed'] and original['owner_native_calls']==24619,'wrong original qualification')
    ids=installation_manifest();require(ids==original['installation'],'worker installation changed')
    service=HIAAgentService(prior/'hia-state',artifact_roots=(prior/'inputs',))
    backend=LeasedBackend(service)
    lease=service.acquire_slot('wsp-f32-pages/20261222-a467/buffer')
    require(lease['generation']=='0','code generation differs')
    allowed={sha256(receipt).hexdigest()}
    def quality(raw):
        if sha256(raw).hexdigest() not in allowed:
            raise OwnerRejected('E_WSP_QUALITY_SOURCE','no trusted candidate quality certificate')
        return json.loads(raw)
    owner=PagedF32Owner(out/'original-contract.sqlite3',backend,quality_validator=quality)
    artifact=backend.put(actual,'wsp-original-parent-anchor',{'qualification_sha256':PINS.qualification_file_sha256})
    head=owner.initialize(artifact,binding)
    edits=[[i,x[0],y[0]] for i,(x,y) in enumerate(zip(struct.iter_unpack('<I',actual),struct.iter_unpack('<I',actual_base))) if x!=y]
    require(len(edits)==3070,'original support changed')
    staged=owner.stage('original3070-mechanism-undo',head,lease,edits,candidate_sha256=pin(actual_base)['sha256'],mode='buffer')
    require(staged['status']=='staged' and owner.inspect()['artifact']==artifact,'partial candidate became active')
    pending=owner.inspect();count=len(backend.log)
    old_receipt_artifact=backend.put(receipt,'wsp-original-numerical-qualification',{})
    code=expected_error(lambda:owner.decide('original-qualification-is-not-candidate-quality',pending,old_receipt_artifact),'E_WSP_QUALITY_BINDING')
    require(owner.inspect()==pending and len(backend.log)==count,'old receipt changed state')
    checks.append({'name':'real_A11_cannot_qualify_new_candidate','code':code,'native_calls':0})
    forged={**json.loads(receipt),'parent_sha256':pin(actual)['sha256'],'candidate_sha256':pin(actual_base)['sha256'],
            'accepted':True,'evaluation_complete':True,'numeric_contract_verified':True,'nested_forward_qualified':True,
            'numeric_contract_sha256':PINS.descriptor_file_sha256,'parent_effective_anchor_sha256':pin(actual)['sha256']}
    forged_artifact=backend.put(wire(forged),'wsp-untrusted-qualification-relabel-fixture',{})
    code=expected_error(lambda:owner.decide('forged-qualification-relabel',pending,forged_artifact),'E_WSP_QUALITY_SOURCE')
    require(owner.inspect()==pending and len(backend.log)==count,'forged receipt changed state')
    checks.append({'name':'self_asserted_quality_fields_not_authority','code':code,'native_calls':0})
    reject=wire({'schema':'hepta.wsp.explicit-rejection-mechanism-fixture.v1','accepted':False,'evaluation_complete':True,
      'parent_sha256':pin(actual)['sha256'],'candidate_sha256':pin(actual_base)['sha256'],
      'evaluation_scope':'mechanism rollback fixture; no candidate model evaluation','scientific_quality_claim':False})
    allowed.add(sha256(reject).hexdigest())
    reject_artifact=backend.put(reject,'wsp-pinned-policy-rejection-fixture',{})
    rollback=owner.decide('original3070-explicit-rejection',pending,reject_artifact)
    require(rollback['complete_parent_restored'] and owner.read(rollback['head']['artifact'])==actual
            and rollback['head']['generation']==0,'full original parent was not restored')
    require(len(backend.log)==6,'expected three forward and three inverse native page calls')
    replay=owner.decide('original3070-explicit-rejection',pending,reject_artifact)
    require(replay==rollback and len(backend.log)==6,'completed rejection replay executed')
    checks.append({'name':'actual3070_full_inverse_and_replay','native_calls':6,'native_subprocesses':6,
                   'active_parent_sha256':artifact['sha256'],'full_parent_restored':True})
    service.release_slot(lease);owner.close();service.close()
    usage=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'schema':'hepta.wsp.a11-original-numeric-binding.v1','completed':True,'binding':binding,'checks':checks,
      'compiler_commit':COMPILER,'installation':ids,'retained_code_lease':lease,
      'original_v3_result':pin((prior/'RESULT.json').read_bytes()),'source_manifest':json.loads((HERE/'SOURCE_MANIFEST.json').read_bytes()),
      'native_calls':sum(x['native_calls'] for x in backend.log),'native_subprocesses':len(backend.log),
      'wall_seconds':time.monotonic()-start,'parent_cpu_seconds':time.process_time()-cpu,
      'children_user_seconds':usage.ru_utime,'children_system_seconds':usage.ru_stime,
      'new_model_forward_calls':0,'production_changed':False,'actual_quality_adopted':False,
      'A11_qualified_point_is_new_candidate_quality':False,'default_runtime_changed':False}
    save(out/'INVOCATIONS.private.json',backend.log);save(out/'RESULT.json',result)
    print(wire({k:result[k] for k in ('completed','native_calls','native_subprocesses','wall_seconds','parent_cpu_seconds','children_user_seconds','children_system_seconds','new_model_forward_calls','actual_quality_adopted')}).decode())
if __name__=='__main__':main()
