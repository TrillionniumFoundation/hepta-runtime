#!/usr/bin/env python3
"""Closed exact old/current HIA schema delta and source-only oracle checks.

No Worker execution, native compiler/target, artifact creation/adoption, or service
launch. All request/response objects are explicitly synthetic schema fixtures.
"""
import argparse
import ast
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

BASE='4544be62643af7116c2a59a588f685dd0dfafa7e'
CORE='9a82b6d732ea3458b25f44ca1c5e7a611d092e07'
OLD='faa057a2318d88a0b4cd296f3eaf315c3a1dbbfd98909dc63c8bfa78a8398e74'
NEW='f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171'
CHANGED=('hia_adopt','hia_candidate','hia_describe','hia_emit','hia_evaluate','hia_verify')
MISSING=object()


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def esc(key):
    return str(key).replace('~','~0').replace('/','~1')


def fact(value, path):
    if value is MISSING:return {'present':False}
    if path.endswith('/description') or path=='/description':
        return {'present':True,'type':'string','description_pin':pin(value.encode())}
    return {'present':True,'value':value}


def changes(old,new,path=''):
    if old is MISSING or new is MISSING:
        node=new if old is MISSING else old
        if isinstance(node,dict) and node:
            for k,v in sorted(node.items()):
                yield from changes(MISSING if old is MISSING else v,
                                   v if old is MISSING else MISSING,path+'/'+esc(k))
            return
        if isinstance(node,list) and node and path.rsplit('/',1)[-1] in ('oneOf','anyOf','allOf'):
            for i,v in enumerate(node):
                yield from changes(MISSING if old is MISSING else v,
                                   v if old is MISSING else MISSING,path+'/'+str(i))
            return
    elif old==new and type(old) is type(new):return
    elif isinstance(old,dict) and isinstance(new,dict):
        for k in sorted(set(old)|set(new)):
            yield from changes(old.get(k,MISSING),new.get(k,MISSING),path+'/'+esc(k))
        return
    elif isinstance(old,list) and isinstance(new,list) and path.rsplit('/',1)[-1] in ('oneOf','anyOf','allOf'):
        for i in range(max(len(old),len(new))):
            yield from changes(old[i] if i<len(old) else MISSING,new[i] if i<len(new) else MISSING,path+'/'+str(i))
        return
    yield {'path':path,'old':fact(old,path),'new':fact(new,path)}


def git(root,*args):return subprocess.check_output(['git','-C',str(root),*args])


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--runtime',type=Path,required=True);p.add_argument('--hepta',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    rt,core,out=a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.output.absolute()
    assert not out.exists() and out.parent.resolve(strict=True)==out.parent and not out.is_relative_to(rt) and not out.is_relative_to(core)
    assert git(rt,'rev-parse','HEAD').decode().strip()==BASE and git(core,'rev-parse','HEAD').decode().strip()==CORE
    assert not git(rt,'status','--short') and not git(core,'status','--short')
    old_raw=(rt/'hia/src/mcp/hia_tool_catalog.json').read_bytes();raw=(rt/'src/mcp/hia_tool_catalog.json').read_bytes()
    retained=rt/'hia/authoring/public_hia_service_current_1420'
    assert pin(old_raw)['sha256']==OLD and pin(raw)['sha256']==NEW
    assert raw==(core/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json').read_bytes()==(retained/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json').read_bytes()
    old={v['name']:v for v in json.loads(old_raw)['tools']};new={v['name']:v for v in json.loads(raw)['tools']}
    assert tuple(sorted(k for k in old if old[k]!=new[k]))==CHANGED
    assert tuple(set(new)-set(old))==('hia_slot_status',)
    sys.path.insert(0,str(retained))
    from hepta.hia_agent_contract import AgentRejected, check_vocabulary, validate
    from tools import generate_hia_mcp_input_diagnostic as diag
    from tools import generate_hia_agent_schema as gen
    checked_schemas=[]
    for label,tools in (('historical_11',old),('exact_current_12',new)):
        for name,tool in tools.items():
            for key in ('inputSchema','outputSchema'):
                check_vocabulary(tool[key])
                checked_schemas.append((label,name,key))
    table=diag.Tables(raw)
    assert len(table.roots)==12 and len(table.data)<=65000
    try:
        diag.Tables(old_raw)
    except ValueError as err:
        assert str(err)=='the slot successor input diagnostic catalog requires twelve tools'
        old_rejection=str(err)
    else:raise AssertionError('historical 11 accepted into current12 native table')
    # The actual current generator source (pseudo) exposes role membership.
    response=gen.source_program(raw,profile='response')
    verify=gen.source_program(raw,profile='verify')
    def dispatch_roles(source):
        body=source.split('def dispatch_schema(',1)[1].split('\ndef ',1)[0]
        return [int(n) for n in re.findall(r'if role == ([0-9]+):',body)]
    response_roles=dispatch_roles(response);verify_roles=dispatch_roles(verify)
    assert response_roles==[1,2,3,4,5,6,8,9,10,11,12] and verify_roles==[7,255]
    manifest=json.loads((rt/'hia/native/public_hia_service_current_1420_sources.json').read_bytes())
    assert 'examples/hia_bootstrap/agent_response_schema.hepta' in manifest['files']
    assert 'examples/hia_bootstrap/agent_verify_response_schema.hepta' not in manifest['files']
    verify_source=core/'examples/hia_bootstrap/agent_verify_response_schema.hepta'
    assert verify_source.is_file()
    # Independently inspect the actual retained HIA f1 dispatch source,
    # not only the Python author pseudo. Its signed result is status u64.
    def hia_roles(path):
        body=path.read_text().split('fn f1(',1)[1].split('\nend',1)[0]
        roles=[int(n) for n in re.findall(r'  (?:v[0-9]+):u64 = const\(\) \{"value":([0-9]+)\}\n  v[0-9]+:bool = compare.eq\(v[0-9]+,v[0-9]+\)',body)]
        assert '4294967293' in body
        return roles
    response_hia=retained/'examples/hia_bootstrap/agent_response_schema.hepta'
    actual_response_roles=hia_roles(response_hia)
    actual_verify_roles=hia_roles(verify_source)
    assert actual_response_roles==response_roles and actual_verify_roles==verify_roles
    service_response=(retained/'tools/generate_hia_mcp_service_response.py').read_bytes()
    response_ast=ast.parse(service_response)
    pseudo=next(ast.literal_eval(x.value) for x in response_ast.body if isinstance(x,ast.Assign) and isinstance(x.targets[0],ast.Name) and x.targets[0].id=='SOURCE')
    assert 'put(w, PURE_WORK, choose(get(w, 264) == 12, 3, choose(get(w, 264) == 16, 12, get(w, 264))))' in pseudo
    assert 'return pure(o, w, 105, P_OUTPUT_SCHEMA' in pseudo
    assert list(new).index('hia_verify')+1==7
    # Full schema oracle; fixtures deliberately do not identify any real artifact.
    fixtures=[]
    def valid(value,schema):
        try:validate(value,schema); return True
        except AgentRejected:return False
    def sample(s, variation=0):
        if s is True:return None
        if s is False:raise ValueError('no false-schema example')
        if 'const' in s:return deepcopy(s['const'])
        if 'enum' in s:return deepcopy(s['enum'][variation%len(s['enum'])])
        for union in ('oneOf','anyOf'):
            if union in s:
                for child in s[union]:
                    try:v=sample(child,variation)
                    except ValueError:continue
                    if valid(v,s):return v
                # For top-level combinators with sibling properties, a regular
                # required-object sample can satisfy the branch instead.
        typ=s.get('type')
        if typ=='object' or 'properties' in s:
            props=s.get('properties',{});v={k:sample(props[k],variation) for k in s.get('required',[]) if k in props}
            return v
        if typ=='array':
            length=s.get('minItems',0)
            if 'contains' in s:length=max(length,1)
            v=[sample(s.get('items',True),variation+i) for i in range(length)]
            if 'contains' in s and not any(valid(item,s['contains']) for item in v):
                v[0]=sample(s['contains'],variation)
            return v
        if typ=='string':
            pattern=s.get('pattern')
            if pattern=='^[0-9a-f]{64}$':return str(variation%10)*64
            if pattern=='^hia://artifacts/[A-Za-z0-9][A-Za-z0-9._~-]{0,191}$':return 'hia://artifacts/schema-fixture'
            if pattern=='^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$':return 'schema-fixture'+str(variation)
            if pattern=='^(0|[1-9][0-9]{0,19})$':return str(variation)
            if pattern:raise ValueError('unhandled source pattern '+pattern)
            return 'x'*max(1,s.get('minLength',0))
        if typ in ('integer','number'):return max(0,s.get('minimum',0))
        if typ=='boolean':return False
        if typ=='null':return None
        return None
    def record(name,tool,area,value,expected):
        results={label:valid(value,t[tool][area]) for label,t in (('old11',old),('new12',new))}
        assert results==expected,(name,results,expected)
        fixtures.append({'case':name,'tool':tool,'schema':area,'synthetic_value':value,'actual_original_schema_oracle':results})
    BOTH={'old11':True,'new12':True};NEWONLY={'old11':False,'new12':True};NEITHER={'old11':False,'new12':False}
    def input_for(tool):return sample(old[tool]['inputSchema'])
    describe={'section':'manifest'}
    record('describe_common','hia_describe','inputSchema',describe,BOTH)
    record('describe_observation_key','hia_describe','inputSchema',dict(describe,observation_key='schema-fixture'),NEWONLY)
    record('describe_bad_observation_key','hia_describe','inputSchema',dict(describe,observation_key='bad key'),NEITHER)
    candidate=input_for('hia_candidate')
    assert valid(candidate,old['hia_candidate']['inputSchema'])
    record('candidate_common','hia_candidate','inputSchema',candidate,BOTH)
    for fmt in ('core-workspace-json.v1','module-workspace-json.v1'):
        v=deepcopy(candidate);v['change']['format']=fmt;record('candidate_'+fmt,'hia_candidate','inputSchema',v,NEWONLY)
    v=deepcopy(candidate);v['change']['format']='unreviewed-format';record('candidate_unknown_format','hia_candidate','inputSchema',v,NEITHER)
    emit=input_for('hia_emit')
    assert valid(emit,old['hia_emit']['inputSchema'])
    record('emit_common','hia_emit','inputSchema',emit,BOTH)
    v=deepcopy(emit);v['output_kind']='executable';record('emit_executable','hia_emit','inputSchema',v,NEWONLY)
    for child in new['hia_emit']['inputSchema']['properties']['codegen']['oneOf'][2:]:
        v=deepcopy(emit);v['codegen']=sample(child)
        record('emit_'+v['codegen']['kind'],'hia_emit','inputSchema',v,NEWONLY)
    v=deepcopy(emit);v['output_kind']='unknown-format';record('emit_unknown_output_kind','hia_emit','inputSchema',v,NEITHER)
    def full_completed(tool,source):
        schema=source[tool]['outputSchema']
        props=schema['properties']
        value={'contract_version':sample(props['contract_version']),'request_id':sample(props['request_id']),
               'status':'completed','result':sample(props['result'])}
        if tool=='hia_verify':
            for check in value['result']['checks']:
                check['status']='not_run'
        return value
    for tool in ('hia_describe','hia_adopt','hia_evaluate','hia_emit','hia_verify'):
        base=full_completed(tool,old)
        # Every fixture is checked on the original full response envelope.
        record(tool+'_common_completed',tool,'outputSchema',base,BOTH)
        a=old[tool]['outputSchema']['properties']['result']['properties']
        b=new[tool]['outputSchema']['properties']['result']['properties']
        for name in sorted(set(b)-set(a)):
            value=deepcopy(base);value['result'][name]=sample(b[name])
            # Some optional field families are conditional. A single newly
            # recognized field can still be insufficient; keep that actual
            # rejection and verify complete explicitly constructed bundles below.
            expected=NEWONLY if valid(value,new[tool]['outputSchema']) else NEITHER
            record(tool+'_new_result_single_'+name,tool,'outputSchema',value,expected)
        if tool in ('hia_emit','hia_verify'):
            def bundle(label, fields, con=None):
                v=deepcopy(base)
                v['result'].update({name:sample(b[name]) for name in fields})
                v['result'].update(con or {})
                if tool=='hia_verify':
                    # Specialized source-profile receipts are core-admission
                    # only, with one check and null base identities.
                    v['result']['subject']={'kind':'core'}
                    v['result']['checks']=v['result']['checks'][:1]
                    check=v['result']['checks'][0]
                    check['claim']='core_admission'
                    check['subject'].update(kind='core',base_program=None,base_core_sha256=None)
                    check['checker']['method']='core_admission'
                record(tool+'_bundle_'+label,tool,'outputSchema',v,NEWONLY)
            mac={'target_triple':'arm64-apple-macos13','object_format':'MACHO64'}
            linux={'target_triple':'x86_64-unknown-linux-gnu','object_format':'elf'}
            x64={'target_triple':'x86_64-unknown-linux-gnu','object_format':'ELF64'}
            if tool=='hia_emit':
                bundle('complete_pipeline',('complete_pipeline_source_profile','target_triple','object_format'),
                       dict(linux,codegen_backend='hia-native-complete-pipeline-source',linker_used=False))
                bundle('typed_workspace',('typed_scalar_workspace_profile','target_triple','object_format'),
                       dict(linux,codegen_backend='hia-native-typed-modules',linker_used=True))
                bundle('selfhost_delivery',('selfhost_delivery_profile',),{'codegen_backend':'hia-selfhost','linker_used':True})
                bundle('hosted_arm_scalar_object',('hosted_scalar_object_profile','hosted_scalar_object_proof_profile','target_triple','object_format'),
                       dict(mac,codegen_backend='hia-direct',linker_used=False))
                bundle('native_arm_scalar_object',('hosted_scalar_object_profile','hosted_scalar_object_proof_profile','hosted_scalar_object_owner_profile','target_triple','object_format'),
                       dict(mac,codegen_backend='hia-native-arm64',linker_used=False))
                bundle('hosted_arm_module',('hosted_scalar_module_object_profile','hosted_scalar_module_object_validation_profile','target_triple','object_format'),
                       dict(mac,codegen_backend='hia-direct',linker_used=False))
                bundle('hosted_x64_leaf_module',('hosted_x64_scalar_leaf_module_plan_profile','hosted_x64_scalar_leaf_module_validation_profile','target_triple','object_format'),
                       dict(x64,codegen_backend='hia-direct',linker_used=False))
                v=deepcopy(base);v['result'].update(dict(linux,complete_pipeline_source_profile=sample(b['complete_pipeline_source_profile']),codegen_backend='hia-direct',linker_used=False))
                record('emit_cross_family_wrong_backend','hia_emit','outputSchema',v,NEITHER)
            else:
                for label,field,target in [('complete_pipeline','complete_pipeline_source_profile',linux),
                                           ('typed_workspace','typed_scalar_workspace_profile',linux),
                                           ('hosted_arm_module','hosted_scalar_module_object_profile',mac),
                                           ('hosted_x64_leaf_module','hosted_x64_scalar_leaf_module_plan_profile',x64)]:
                    bundle(label,(field,'target_triple','object_format'),target)
                bundle('hosted_arm_scalar_proof',('hosted_scalar_object_proof_profile','target_triple','object_format'),mac)
    # Proof checker compatibility is not a simple additive enum. The old
    # second native-only checker branch disappeared, while the new independent
    # scalar-call equivalence method has its own claim-domain condition.
    proof=full_completed('hia_verify',old)
    old_checker=old['hia_verify']['outputSchema']['properties']['result']['properties']['checks']['items']['properties']['checker']
    legacy_proof=deepcopy(proof)
    legacy_proof['result']['checks'][0]['checker']=sample(old_checker['oneOf'][1])
    legacy_proof['result']['checks'][0]['checker']['method']='checked_supplied_machine_bytes'
    record('verify_historical_native_only_checker','hia_verify','outputSchema',legacy_proof,{'old11':True,'new12':False})
    current_proof=deepcopy(proof)
    current_proof['result']['checks'][0]['checker']['method']='independent_scalar_call_core_equivalence'
    current_proof['result']['checks'][0]['checker']['name']='hepta.hia_scalar_call_equivalence.validate_equivalence'
    current_proof['result']['checks'][0]['claim']='behavior_equivalence'
    current_proof['result']['checks'][0]['property']['id']='behavior_equivalence'
    record('verify_current_independent_scalar_call_equivalence_checker','hia_verify','outputSchema',current_proof,NEWONLY)
    bad_proof=deepcopy(current_proof);bad_proof['result']['checks'][0]['claim']='core_admission'
    record('verify_current_wrong_claim_for_checker','hia_verify','outputSchema',bad_proof,NEITHER)
    slot_input=sample(new['hia_slot_status']['inputSchema'])
    assert valid(slot_input,new['hia_slot_status']['inputSchema']) and 'hia_slot_status' not in old
    fixtures.append({'case':'slot_status_current_input','tool':'hia_slot_status','schema':'inputSchema',
                     'synthetic_value':slot_input,'actual_original_schema_oracle':{'old11':'undeclared','new12':True},
                     'installed_or_executed':False})
    # Original current verify role has a distinct result schema, but the common
    # locally constructed rejected envelope is identical after removing the
    # result field which is forbidden by the rejected branch.
    def rejection_projection(schema):
        v=deepcopy(schema)
        assert {'required':['result']} in [b.get('not') for b in v['oneOf'] if b.get('properties',{}).get('status')=={'const':'rejected'}]
        del v['properties']['result']
        return v
    assert rejection_projection(new['hia_verify']['outputSchema'])==rejection_projection(new['hia_read']['outputSchema'])
    rejected_schema=new['hia_verify']['outputSchema']['properties']
    rejected={'contract_version':sample(rejected_schema['contract_version']),'request_id':sample(rejected_schema['request_id']),
              'status':'rejected','error':sample(rejected_schema['error'])}
    assert valid(rejected,new['hia_verify']['outputSchema']) and valid(rejected,new['hia_read']['outputSchema'])
    invalid=dict(rejected,result={});assert not valid(invalid,new['hia_verify']['outputSchema']) and not valid(invalid,new['hia_read']['outputSchema'])
    # File/path/field-level source evidence, distinct from business execution.
    source_file=core/'hepta/hia_agent_service.py'
    txt=source_file.read_text(); service_tree=ast.parse(txt)
    business={}
    for tool in (*CHANGED,'hia_slot_status'):
        matches=[f for n in service_tree.body if isinstance(n,ast.ClassDef) for f in n.body if isinstance(f,ast.FunctionDef) and f.name=='_'+tool]
        assert len(matches)==1
        fn=matches[0]
        business[tool]={'path':'hepta/hia_agent_service.py','function':fn.name,'lines':[fn.lineno,fn.end_lineno],
                        'function_source':pin(ast.get_source_segment(txt,fn).encode()),
                        'retained_current_service_author_member': 'hepta/hia_agent_service.py' in manifest['files'],
                        'source_scope':'hosted Business Worker source; no native service-owner execution proved'}
    rows={}
    for name in CHANGED:
        fields=[]
        for v in changes(old[name],new[name]):
            path=v['path']
            if path.startswith('/inputSchema'):
                v['current_validation_source_role']='service:input_schema'
            elif path.startswith('/outputSchema'):
                v['current_validation_source_role']='separate_verify_response_schema_not_retained_as_service_role' if name=='hia_verify' else 'service:output_schema'
            else:v['current_validation_source_role']='service:catalog descriptor'
            v['historical_compact_current_schema_admitted']=False
            fields.append(v)
        rows[name]=fields
    output={'schema':'hepta.audit.current-1420-typed-catalog-delta-source.v1','status':'EXPLICIT_SOURCE_SCHEMA_DESCRIPTION_NOT_RUNTIME_AUTHORITY',
            'old_catalog':pin(old_raw),'new_catalog':pin(raw),'changed_common_tools':list(CHANGED),'added_tool':'hia_slot_status',
            'typed_field_changes':rows,'typed_field_change_counts':{k:len(v) for k,v in rows.items()},
            'complete_original_schema_vocabulary_checks':len(checked_schemas),
            'native_source_validation_mapping':{'current_input_table':{'roots':table.roots,'rules':len(table.rules),'table_bytes':len(table.data),'data_pin':pin(bytes(table.data)),'original_old11_refusal':old_rejection},
              'response_author_pseudo':{**pin(response.encode()),'roles':response_roles,'actual_retained_hia_f1_dispatch_roles':actual_response_roles,'actual_retained_hia_source':pin(response_hia.read_bytes())},'verify_author_pseudo':{**pin(verify.encode()),'roles':verify_roles,'actual_core_hia_f1_dispatch_roles':actual_verify_roles},
              'verify_specialized_core_source':{'path':str(verify_source.relative_to(core)),**pin(verify_source.read_bytes()),'current_service_author_member':False},
              'current_service_response_pseudo_source':{'path':'tools/generate_hia_mcp_service_response.py',**pin(service_response),'phase104_uses_ordinary_tool_ordinal':True,'verify_role7_missing_in_ordinary_output_schema_author':True,'business_or_target_observed':False},
              'shared_generic_rejected_envelope_exact_projection':True,'actual_full_schema_shared_rejected_fixture_accepted':True,'actual_full_schema_rejected_with_result_refused':True},
            'source_business_handlers':business,'actual_full_schema_controls':fixtures,'full_schema_control_count':len(fixtures),
            'synthetic_schema_fixtures_only':True,'native_target_executed':False,'native_compact_current_catalog_admitted':False,
            'slot_status_installed':False,'production_activated':False}
    out.write_text(json.dumps(output,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':output['status'],'field_counts':output['typed_field_change_counts'],'full_schema_controls':len(fixtures),'input_rules':len(table.rules),'response_roles':response_roles,'verify_roles':verify_roles},sort_keys=True))


if __name__=='__main__':main()
