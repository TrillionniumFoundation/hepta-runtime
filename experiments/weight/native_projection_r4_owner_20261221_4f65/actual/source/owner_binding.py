"""Independent byte/request binding for the unchanged gzip/F64 owner, no norm."""
from pathlib import Path
import re,struct
from io_support import canonical,need,parse,sha,stable_read

def same(a,b,label):need(canonical(a)==canonical(b),label)
def valid_sha(x):return type(x) is str and re.fullmatch('[0-9a-f]{64}',x) is not None

def unwrap(value,p):
    need(type(value) is dict and set(value)=={'schema','route','result'},'complete MCP wrapper')
    need(value['schema']=='hepta.weight.gzip-f64-mcp-response.research.v1','F64 MCP schema')
    expected={'adapter_source_sha256':p['adapter_source_sha256'],'research_MCP_route_installed':True,
        'original_primitive_profile_owner_MCP_route_installed':False,'original_profile_is_qualification_snapshot':True,
        'fixed_operator_installation':True,'kernel':p['patch_kernel_identity'],'production_eligible':False,
        'new_model_quality_evaluation':False}
    same(value['route'],expected,'exact historical kernel and later research adapter')
    need(type(value['result']) is dict,'MCP result object');return value['result']

def owner_sha(p):
    return sha(canonical({'schema':'hepta.weight.gzip-f64-owner.v1','state':p['state_dir'],
                         'implementation':p['core8_sha256'],'kernel':p['patch_kernel_identity']}))

def operation(request,p,parent_id=None):
    return {'request':request,'parent_artifact_id':parent_id,'generation':int(parent_id is not None),
            'direction':int(parent_id is not None),'original_r3_sha256':p['r3_gzip_sha256']}

def request_binding(request,p,parent_id=None):
    roots=p['controller_workspace_roots'] if parent_id is None else [p['state_dir']+'/weight-artifacts-v1']
    return {'schema':'hepta.weight.gzip-f64-request.v1','operation':operation(request,p,parent_id),
            'roots':roots,'state':p['state_dir'],'owner':owner_sha(p),'implementation':p['core8_sha256'],
            'kernel':p['patch_kernel_identity']}

def patch_wire(source_head,target_head,request,p,parent_id=None):
    need(len(source_head)==len(target_head)==1568 and source_head[1176:]==target_head[1176:],'literal196 and unchanged B49')
    before=struct.unpack('<196Q',source_head);after=struct.unpack('<196Q',target_head)
    edits=[(i,before[i],after[i]) for i in range(147) if before[i]!=after[i]]
    need(1<=len(edits)<=147,'nonempty Q-only records')
    binding=request_binding(request,p,parent_id);digest=sha(canonical(binding));generation=int(parent_id is not None)
    header=bytearray(384)
    for offset,value in [(0,int.from_bytes(b'HQ64PT01','little')),(8,1),(16,len(edits)),(24,32),(32,8),
        (40,1568),(48,0),(56,147),(256,generation),(264,generation+1),(272,generation),(280,1)]:
        struct.pack_into('<Q',header,offset,value)
    for offset,value in [(64,owner_sha(p)),(96,request['expected_source_sha256']),(128,request['expected_target_sha256']),
        (160,sha(source_head)),(192,sha(target_head)),(224,request['problem_sha256']),(288,digest),
        (320,request['protocol_sha256']),(352,p['r3_gzip_sha256'])]:
        need(valid_sha(value),'exact request commitment');header[offset:offset+32]=bytes.fromhex(value)
    records=b''.join(struct.pack('<4Q',i,8*i,a,b) for i,a,b in edits)
    return bytes(header)+records,bytes(header),binding

def make_forward(p,protocol_sha):
    return {'request_id':p['patch_request_id'],'source_path':p['frozen_root']+'/inputs/R3_MODEL.json.gz',
        'target_path':p['frozen_root']+'/inputs/E6_MODEL.json.gz','expected_source_sha256':p['r3_gzip_sha256'],
        'expected_target_sha256':p['e6_gzip_sha256'],'expected_source_head_sha256':p['r3_head_sha256'],
        'expected_target_head_sha256':p['e6_head_sha256'],'problem_sha256':p['problem_sha256'],
        'protocol_sha256':protocol_sha,'squared_q_step':p['transport_squared_budget']}

def make_inverse(forward,p,artifact_id):
    x=dict(forward);x.update(request_id=p['restore_request_id'],
        source_path=p['state_dir']+'/weight-artifacts-v1/'+artifact_id+'/model.json.gz',
        target_path=forward['source_path'],expected_source_sha256=forward['expected_target_sha256'],
        expected_target_sha256=forward['expected_source_sha256'],
        expected_source_head_sha256=forward['expected_target_head_sha256'],
        expected_target_head_sha256=forward['expected_source_head_sha256'])
    return x

def expected_step(p):
    return {'sum_grid_squared_hex':p['cached_source_step_grid_hex'],
        'grid_squared_denominator_power_of_two':2148,'checked_parameters':147,
        'budget':p['transport_squared_budget'],'within_budget':True,
        'original_parent_radius4_recomputed':False}

def expected_subject(p,artifact_id,request,target_bytes,parent_id=None):
    need(type(artifact_id) is str and re.fullmatch('wg64_[0-9a-f]{64}',artifact_id) is not None,'valid artifact subject id')
    need(parent_id is None or type(parent_id) is str and re.fullmatch('wg64_[0-9a-f]{64}',parent_id) is not None,'valid restore parent id')
    root=p['state_dir']+'/weight-artifacts-v1/'+artifact_id
    return {'schema':'hepta.weight.gzip-f64-evaluation-subject.v1','artifact_id':artifact_id,
        'artifact_path':root+'/model.json.gz','manifest_path':root+'/manifest.json',
        'source_sha256':request['expected_source_sha256'],'target_sha256':request['expected_target_sha256'],
        'head196_sha256':request['expected_target_head_sha256'],'byte_length':target_bytes,
        'generation':1+int(parent_id is not None),'restoration_of':parent_id,
        'original_r3_sha256':p['r3_gzip_sha256'],'kernel':p['patch_kernel_identity'],
        'owner_sha256':owner_sha(p),'all_non_q_raw_values_unchanged':True,'complete_head_verified':True,
        'source_modified':False,'incumbent_pointer_modified':False,'production_eligible':False,
        'behavior_evaluated_by_owner':False}

def verify_artifact(p,subject,request,source_gzip,target_gzip,source_head,target_head,parent_id=None):
    """Complete readback; numerical model parsing remains the pinned owner's job."""
    need(type(subject) is dict,'complete subject object')
    artifact_id=subject.get('artifact_id')
    need(type(artifact_id) is str and re.fullmatch('wg64_[0-9a-f]{64}',artifact_id) is not None,'artifact id')
    expected=expected_subject(p,artifact_id,request,len(target_gzip),parent_id)
    same(subject,expected,'complete subject and original restore lineage')
    directory=Path(p['state_dir'])/'weight-artifacts-v1'/artifact_id
    need(directory.is_dir() and directory.resolve()==directory,'contained artifact directory')
    need(sorted(x.name for x in directory.iterdir())==['manifest.json','model.json.gz'],'complete two-member artifact')
    raw_manifest=stable_read(directory/'manifest.json',512<<10);manifest=parse(raw_manifest)
    raw_model=stable_read(directory/'model.json.gz',512<<10)
    need(raw_model==target_gzip,'entire gzip equals historically evaluated target bytes')
    need(sha(source_gzip)==request['expected_source_sha256'] and sha(target_gzip)==request['expected_target_sha256'],'whole gzip roles')
    need(sha(source_head)==request['expected_source_head_sha256'] and sha(target_head)==request['expected_target_head_sha256'],'literal full196 head roles')
    need(type(manifest) is dict,'manifest object')
    without=dict(manifest);need(without.pop('artifact_id',None)==artifact_id,'manifest id field')
    need('wg64_'+sha(canonical(without))==artifact_id,'canonical complete manifest identity')
    wire,header,binding=patch_wire(source_head,target_head,request,p,parent_id)
    digest=sha(canonical(binding));non_q=manifest.get('non_q_raw_commitment_sha256')
    need(valid_sha(non_q),'retained non-Q commitment format')
    return verify_manifest_and_journal(p,request,parent_id,source_gzip,target_gzip,source_head,target_head,
        artifact_id,expected,raw_manifest,manifest,wire,header,binding,digest,non_q)

def verify_manifest_and_journal(p,request,parent_id,source_gzip,target_gzip,source_head,target_head,
        artifact_id,subject,raw_manifest,manifest,wire,header,binding,digest,non_q):
    receipt={'status':0,'snapshot_sha256':sha(source_head),'request_sha256':sha(wire),
        'expected_header_sha256':sha(header),'output_sha256':sha(target_head),'input_unchanged':True,
        'canaries_unchanged':True,'rejected_output_unchanged':None,'passed':True,'actual_patch_calls':1}
    native={'schema':'hepta.weight.gzip-f64-native-return.v1','request_digest':digest,
        'output_hex':target_head.hex(),'receipt':receipt}
    expected={'schema':'hepta.weight.native-gzip-f64.v1','artifact_id':artifact_id,
        'operation':operation(request,p,parent_id),'owner_sha256':owner_sha(p),
        'implementation_sha256':p['core8_sha256'],'kernel':p['patch_kernel_identity'],
        'request_digest':digest,'source_bytes':len(source_gzip),'target_bytes':len(target_gzip),
        'non_q_raw_commitment_sha256':non_q,'source_gzip_hex':source_gzip.hex(),
        'complete_head_hex':target_head.hex(),'step':expected_step(p),'native':native}
    same(manifest,expected,'full manifest, saved exact step and native receipt')
    records=verify_journal(p,request,binding,native,artifact_id,raw_manifest,source_gzip,target_gzip,source_head,target_head,wire,header)
    return {'artifact_id':artifact_id,'subject':subject,'manifest_sha256':sha(raw_manifest),
        'whole_gzip_sha256':sha(target_gzip),'head196_sha256':sha(target_head),
        'native_request_sha256':sha(wire),'native_header_sha256':sha(header),
        'request_digest':digest,'request_records':(len(wire)-384)//32,
        'non_q_raw_commitment_sha256':non_q,'journal_pins':records,
        'full_model_JSON_reparsed_by_controller':False,'new_host_norm_evaluations':0,
        'new_quality_evaluations':0,'whole_gzip_identity_required':True,
        'non_q_semantics_enforced_by_pinned_owner':True,'owner_behavior_evaluation':False},wire

def verify_operation_response(result,p,expected):
    same(result,{'subject':expected,'reused':False,'actual_native_patch_calls_this_invocation':1,
        'retained_native_patch_calls':1,'journal_path':p['state_dir']+'/weight-cohort-journal-v1/'+
        (p['restore_request_id'] if expected['restoration_of'] is not None else p['patch_request_id']),
        'production_eligible':False},'fresh one-call owner operation response')

def verify_journal(p,request,binding,native,artifact_id,raw_manifest,source_gzip,target_gzip,source_head,target_head,wire,header):
    digest=sha(canonical(binding));journal=Path(p['state_dir'])/'weight-cohort-journal-v1'/request['request_id']
    records={'request.json':binding,
        'source.snapshot.json':{'gzip_hex':source_gzip.hex(),'sha256':sha(source_gzip)},
        'target.snapshot.json':{'gzip_hex':target_gzip.hex(),'sha256':sha(target_gzip)},
        'native.intent.json':{'schema':'hepta.weight.gzip-f64-native-intent.v1','request_digest':digest,
            'source_head_sha256':sha(source_head),'request_sha256':sha(wire),
            'expected_header_sha256':sha(header),'expected_complete_output_sha256':sha(target_head),
            'kernel':p['patch_kernel_identity']},
        'native.returned.json':native,
        'publication.intent.json':{'request_digest':digest,'artifact_id':artifact_id,
            'manifest_sha256':sha(raw_manifest),'target_sha256':sha(target_gzip)},
        'outcome.json':{'schema':'hepta.weight.gzip-f64-outcome.v1','request_digest':digest,
            'artifact_id':artifact_id,'target_sha256':sha(target_gzip),
            'original_gzip_bytes_preserved':True,'retained_native_patch_calls':1}}
    pins=[]
    for name,value in records.items():
        raw=stable_read(journal/name,512<<10);same(parse(raw),value,'durable owner '+name)
        pins.append({'path':str(journal/name),'bytes':len(raw),'sha256':sha(raw)})
    return pins
