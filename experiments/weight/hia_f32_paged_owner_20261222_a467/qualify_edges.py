# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Real-native edge qualification; synthetic numeric fixtures are not Pocket contracts."""
from copy import deepcopy
from hashlib import sha256
import argparse,json
from pathlib import Path
import resource,struct,subprocess,sys,time
from owner_metadata_v2 import OwnerRejected,wire
from paged_owner import PagedF32Owner
from leased_backend import LeasedBackend
from qualify import COMPILER,require,pin,save,synthetic,expected_error

def main():
    p=argparse.ArgumentParser()
    for name in ('compiler','prior-run','output','pocket-snapshot'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();root=a.compiler.resolve();prior=a.prior_run.resolve();out=a.output.resolve()
    out.mkdir(mode=0o700);start=time.monotonic();cpu=time.process_time()
    sys.path.insert(0,str(root))
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    require(subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()==COMPILER,'compiler changed')
    prior_result=json.loads((prior/'RESULT.json').read_bytes())
    require(prior_result['completed'] and prior_result['owner_native_calls']==24619,'wrong prior epoch')
    ids=installation_manifest();require(ids==prior_result['installation'],'installation changed')
    service=HIAAgentService(prior/'hia-state',artifact_roots=(prior/'inputs',))
    backend=LeasedBackend(service)
    leases={m:service.acquire_slot('wsp-f32-pages/20261222-a467/'+m) for m in ('scalar','buffer')}
    require(all(x['generation']=='0' for x in leases.values()),'future acquisition did not observe rollback')
    allowed=set();owners=[];checks=[]
    def quality(raw):
        require(sha256(raw).hexdigest() in allowed,'unbound quality fixture')
        return json.loads(raw)
    def decision(before,after,accepted,extra=None):
        raw=wire({'schema':'hepta.wsp.synthetic-quality-fixture.v1','parent_sha256':pin(before)['sha256'],
            'candidate_sha256':pin(after)['sha256'],'evaluation_complete':True,'accepted':accepted,
            'scientific_quality_claim':False,**(extra or {})})
        allowed.add(sha256(raw).hexdigest());return backend.put(raw,'wsp-synthetic-decision',{})
    def initialize(label,raw,extra=None):
        o=PagedF32Owner(out/(label+'.sqlite3'),backend,quality_validator=quality);owners.append(o)
        artifact=backend.put(raw,'wsp-edge-parent',{'fixture':label})
        binding={'dtype':'f32le','shape':[768,768],'initial_sha256':artifact['sha256'],
            'tensor_name':'synthetic.edge','inference_representation':'synthetic_raw_tensor',
            'inference_equivalence_attested':False,**(extra or {})}
        return o,o.initialize(artifact,binding)
    parent,_,_=synthetic()
    edits=[[i,struct.unpack_from('<I',parent,4*i)[0],struct.unpack_from('<I',parent,4*i)[0]^1] for i in (0,1024,589823)]
    target=bytearray(parent)
    for i,old,new in edits:struct.pack_into('<I',target,4*i,new)
    target=bytes(target);reject=decision(parent,target,False)
    for mode in ('scalar','buffer'):
        o,head=initialize('alias-'+mode,parent);args={'expected':deepcopy(head),'lease':deepcopy(leases[mode]),'edits':deepcopy(edits)}
        begin=len(backend.log)
        def alias(index,*_):
            if index==begin:
                args['expected']['generation']=False;args['lease']['generation']='999';args['edits'][-1][2]=0x7fc00001
        backend.page_hook=alias
        st=o.stage('alias',**args,candidate_sha256=pin(target)['sha256'],mode=mode);backend.page_hook=None
        require(st['status']=='staged' and st['candidate_artifact']['sha256']==pin(target)['sha256'],'alias escaped')
        roll=o.decide('reject',st['head'],reject)
        require(roll['complete_parent_restored'] and o.read(roll['head']['artifact'])==parent,'alias inverse')
        count=len(backend.log)
        code=expected_error(lambda:o.stage('alias',head,leases[mode],edits,candidate_sha256='0'*64,mode=mode),'E_WSP_REQUEST_CONFLICT')
        require(count==len(backend.log),'conflict executed')
        checks.append({'name':'caller_alias_and_key_conflict','mode':mode,'native_calls':sum(x['native_calls'] for x in backend.log[begin:]),'code':code,'full_parent_restored':True})
    o,head=initialize('inverse-failure',parent)
    st=o.stage('stage',head,leases['buffer'],edits,candidate_sha256=pin(target)['sha256'],mode='buffer')
    begin=len(backend.log)
    def fault(index,*_):
        if index-begin==2:raise RuntimeError('injected inverse third-page result unavailable')
    backend.page_hook=fault
    try:o.decide('reject',st['head'],reject);raise AssertionError('missing inverse fault')
    except RuntimeError as exc:require('injected inverse third-page' in str(exc),'unexpected inverse error')
    backend.page_hook=None;current=o.inspect()
    require(current['artifact']==head['artifact'] and current['reservation']=='reject' and current['state']=='quality_pending' and current['candidate_artifact'] is not None,'inverse failure lost ownership')
    same=expected_error(lambda:o.decide('reject',st['head'],reject),'E_WSP_UNKNOWN')
    fresh=expected_error(lambda:o.decide('fresh',current,reject),'E_WSP_BUSY')
    require(len(backend.log)-begin==2,'inverse replay')
    checks.append({'name':'injected_inverse_failure','completed_inverse_pages':2,'same_key':same,'fresh_key':fresh,'active_parent_unchanged':True,'reservation_retained':True})
    snap=a.pocket_snapshot.resolve()
    actual=b''.join((snap/('parent_scorer_1.part%02d.f32le'%i)).read_bytes() for i in range(3))
    rows=(snap/'base_scorer_1_rows.part00.f32le').read_bytes()
    require(pin(actual)=={'bytes':2359296,'sha256':'741ead2a4b64e46c5d08511aee1a7b4ba8e476a97d95b25e8f4352bfdb5ad26b'},'actual parent changed')
    require(pin(rows)=={'bytes':12288,'sha256':'a2ade4eb770e6b4a653706d6d2ba0a7e22b5979b113547a1d64e660816e15951'},'actual base rows changed')
    actual_base=rows+actual[len(rows):]
    triples=[[i,x[0],y[0]] for i,(x,y) in enumerate(zip(struct.iter_unpack('<I',actual),struct.iter_unpack('<I',actual_base))) if x!=y]
    require(len(triples)==3070,'actual old support changed')
    binding={'tensor_name':'snapshot.parent_scorer_1','source_role':'original_torch_effective_norm_anchor',
        'inference_representation':'nested_factor','parent_effective_anchor_sha256':pin(actual)['sha256'],
        'numeric_contract_id':None,'numeric_contract_sha256':None}
    o,head=initialize('actual-unknown-numeric',actual,binding);begin=len(backend.log)
    st=o.stage('undo',head,leases['buffer'],triples,candidate_sha256=pin(actual_base)['sha256'],mode='buffer')
    pending=o.inspect();accepted=decision(actual,actual_base,True);count=len(backend.log)
    code=expected_error(lambda:o.decide('accept',pending,accepted),'E_WSP_NUMERIC_CONTRACT')
    require(o.inspect()==pending and len(backend.log)==count,'unknown numeric contract published')
    roll=o.decide('reject',pending,decision(actual,actual_base,False))
    require(roll['complete_parent_restored'] and o.read(roll['head']['artifact'])==actual,'actual numeric rollback')
    checks.append({'name':'actual_nested_unknown_contract','numeric_contract_id':None,'code':code,
        'parent_anchor_sha256':pin(actual)['sha256'],'base_sha256':pin(actual_base)['sha256'],
        'native_calls':sum(x['native_calls'] for x in backend.log[begin:]),'full_parent_restored':True})
    expected_error(lambda:initialize('wrong-anchor',actual,{**binding,'parent_effective_anchor_sha256':pin(actual_base)['sha256']}),'E_WSP_NUMERIC_ANCHOR')
    checks.append({'name':'base_cannot_replace_parent_anchor','code':'E_WSP_NUMERIC_ANCHOR'})
    contract=wire({'schema':'synthetic.binding-test.v1','production_contract':False})
    numeric={'inference_representation':'nested_factor','parent_effective_anchor_sha256':pin(parent)['sha256'],
        'numeric_contract_id':'SYNTHETIC-QUALIFICATION-NOT-A-POCKET-CONTRACT','numeric_contract_sha256':sha256(contract).hexdigest()}
    o,head=initialize('synthetic-numeric-binding',parent,numeric)
    st=o.stage('stage',head,leases['buffer'],edits,candidate_sha256=pin(target)['sha256'],mode='buffer')
    valid={**numeric,'numeric_contract_verified':True,'nested_forward_qualified':True}
    for label,change in [('id',{'numeric_contract_id':'wrong'}),('sha',{'numeric_contract_sha256':'0'*64}),
        ('anchor',{'parent_effective_anchor_sha256':'0'*64}),('verified',{'numeric_contract_verified':False}),('forward',{'nested_forward_qualified':False})]:
        d=decision(parent,target,True,{**valid,**change});count=len(backend.log)
        code=expected_error(lambda:o.decide(label,st['head'],d),'E_WSP_NUMERIC_CONTRACT')
        require(len(backend.log)==count and o.inspect()==st['head'],'numeric mismatch changed owner')
        checks.append({'name':'synthetic_numeric_'+label,'code':code,'native_calls':0})
    accepted=o.decide('accept',st['head'],decision(parent,target,True,valid))
    require(accepted['status']=='quality_accepted' and o.read(accepted['head']['artifact'])==target,'synthetic positive binding')
    checks.append({'name':'synthetic_positive_numeric_binding','whole_candidate_published':True,'actual_pocket_quality_admitted':False})
    for lease in leases.values():service.release_slot(lease)
    usage=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'schema':'hepta.wsp.f32-pages-edge-qualification.v1','completed':True,'compiler_commit':COMPILER,'installation':ids,
        'prior_result':pin((prior/'RESULT.json').read_bytes()),'sources':{p.name:pin(p.read_bytes()) for p in Path(__file__).parent.iterdir() if p.is_file()},
        'checks':checks,'native_calls':sum(x['native_calls'] for x in backend.log),'native_subprocesses':len(backend.log),
        'wall_seconds':time.monotonic()-start,'parent_cpu_seconds':time.process_time()-cpu,
        'children_user_seconds':usage.ru_utime,'children_system_seconds':usage.ru_stime,'new_model_forward_calls':0,
        'actual_pocket_quality_admitted':False,'numeric_contract_unknown_blocks_publication':True,'default_runtime_changed':False}
    save(out/'INVOCATIONS.private.json',backend.log);save(out/'RESULT.json',result)
    for o in owners:o.close()
    service.close()
    print(wire({k:result[k] for k in ('completed','native_calls','native_subprocesses','wall_seconds','parent_cpu_seconds',
        'children_user_seconds','children_system_seconds','actual_pocket_quality_admitted')}).decode())
if __name__=='__main__':main()
