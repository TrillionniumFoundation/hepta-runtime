#!/usr/bin/env python3
"""Actual published tools/list request syntax + original public input schemas.
No session, P_ADMISSION, bridge, owner, resource lookup or business call.
"""
import argparse,copy,gzip,hashlib,json,struct,subprocess,sys
from pathlib import Path
RT='4544be62643af7116c2a59a588f685dd0dfafa7e';CORE='9a82b6d732ea3458b25f44ca1c5e7a611d092e07';BASE='43b6e831d2af7dc83e83a9fbfc0fd85623c58030';PRIOR='909e2f97163cd7bc887783143926857a63f56774'
PUBLISHED='experiments/hia-current-1420-full-discovery-source-chain-20261224/ACTUAL_DISCOVERY_SOURCE_CHAIN.legacy.json.gz'
PRIOR_FIXTURES='experiments/hia-current-1420-typed-catalog-delta-20261224/TYPED_CATALOG_DELTA_AND_SOURCE_SCHEMA_CONTROLS.json.gz'
RETAINED='hia/authoring/public_hia_service_current_1420/'
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def require(b,m):
    if not b:raise ValueError(m)
def git(r,*args):return subprocess.check_output(['git','-C',str(r),*args])
def exact(r,rel,rev):
    raw=(r/rel).read_bytes();require(raw==git(r,'show',rev+':'+str(rel)),'exact source differs '+str(rel));return raw
def wire(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def span_at(span):return (span&16777215)-1
def span_size(span):return ((span>>24)&16777215)-span_at(span)
def q(b,offset):return struct.unpack_from('<Q',b,offset)[0]
def diff(a,b,path=''):
    if type(a)==type(b) and a==b:return []
    if isinstance(a,dict) and isinstance(b,dict):
        out=[]
        for k in sorted(set(a)|set(b)):
            p=path+'/'+str(k).replace('~','~0').replace('/','~1')
            if k not in a:out.append({'path':p,'old_present':False,'new':b[k]})
            elif k not in b:out.append({'path':p,'old':a[k],'new_present':False})
            else:out+=diff(a[k],b[k],p)
        return out
    if isinstance(a,list) and isinstance(b,list) and path.rsplit('/',1)[-1] in ('oneOf','anyOf','allOf'):
        out=[]
        for i in range(max(len(a),len(b))):
            p=path+'/'+str(i)
            if i>=len(a):out.append({'path':p,'old_present':False,'new':b[i]})
            elif i>=len(b):out.append({'path':p,'old':a[i],'new_present':False})
            else:out+=diff(a[i],b[i],p)
        return out
    return [{'path':path,'old':a,'new':b}]

def main():
    p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path,required=True);p.add_argument('--hepta',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();rt,core,out=a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.output.absolute();require(out.parent.resolve(strict=True)==out.parent and not out.exists() and not out.is_relative_to(rt) and not out.is_relative_to(core),'fresh output required');require(git(rt,'rev-parse','HEAD').decode().strip()==RT and git(core,'rev-parse','HEAD').decode().strip()==CORE,'exact pinned source pair required');require(not git(rt,'status','--short') and not git(core,'status','--short'),'clean sources required')
    sys.path.insert(0,str(core))
    from hepta.hia_program_runtime import _Machine,_Owner,_View,HIAProgramBudgetExceeded
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    from hepta.hia_agent_contract import AgentRejected,validate,check_vocabulary
    from tools import generate_hia_mcp_sdk_request as sdk,generate_hia_mcp_input_diagnostic as diagnostic,generate_hia_agent_schema as generic
    from tools.check_hia_agent_schema_sources import _require_source_scope
    _require_source_scope();manifest_raw=exact(rt,'hia/native/public_hia_service_current_1420_sources.json',RT);manifest=json.loads(manifest_raw)['files'];catalog=exact(core,'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',CORE);require(catalog==exact(rt,'src/mcp/hia_tool_catalog.json',RT),'exact current catalog pair differs');catpin=pin(catalog)['sha256'];current=json.loads(catalog)['tools'];historical=json.loads(exact(rt,'hia/src/mcp/hia_tool_catalog.json',RT))['tools'];prior={t['name']:t for t in historical}
    published_gz=git(rt,'show',BASE+':'+PUBLISHED);published=gzip.decompress(published_gz);require(pin(published)['sha256']=='2639ef7bbd57d6466224c7a111b3409cf393ab0ee853373f354a9a7e5d32cdb1','actual published source fixture pin differs');public=json.loads(published)['result']['tools'];require(len(public)==15 and public[:12]==[{'title':t['name'].replace('_',' ').upper(),**t} for t in current],'complete published HIA input schema rows differ')
    tools={t['name']:t for t in public[:12]};names=list(tools);require(names[-1]=='hia_slot_status' and list(prior)==names[:-1],'tool family domain differs')
    def selected(name,source,retained=True):
        rel='examples/hia_bootstrap/'+name+'.hepta';raw=exact(core,rel,CORE);require(source==raw,'exact current author source replay differs '+name)
        if retained:require(raw==exact(rt,RETAINED+rel,RT) and pin(raw)=={k:manifest[rel][k] for k in ('bytes','sha256')},'retained exact source differs '+name)
        return assemble_program(raw),pin(raw)
    sdk_model,sdk_pin=selected('mcp_sdk_request',sdk.render().encode());diag_model,diag_pin=selected('mcp_input_diagnostic',render_assembly(diagnostic.document(diagnostic.source_program(catalog),'mcp_input_diagnostic')).encode());gen_model,gen_pin=selected('agent_schema',render_assembly(generic.document(raw=catalog,profile='input')).encode(),False)
    models={'sdk':sdk_model,'raw_diagnostic':diag_model,'canonical_generic':gen_model};schema_deltas={}
    for n,t in tools.items():
        check_vocabulary(t['inputSchema']);old=prior.get(n);s=t['inputSchema'];old_s=old['inputSchema'] if old else None
        schema_deltas[n]={'catalog_ordinal':names.index(n)+1,'sdk_ordinal':15 if n=='hia_slot_status' else names.index(n)+1,'published_input_schema':pin(wire(s)),'historical_input_schema':pin(wire(old_s)) if old else None,'input_schema_changed':old_s!=s,'required':s.get('required',[]),'properties':list(s.get('properties',{})),'input_schema_delta':diff(old_s,s) if old else [{'path':'','old_present':False,'new':s}]}
    def valid(value,schema):
        try:validate(value,schema);return True
        except AgentRejected:return False
    def sample(s,variation=0):
        if s is True:return None
        if s is False:raise ValueError('false schema has no example')
        if 'const' in s:return copy.deepcopy(s['const'])
        if 'enum' in s:return copy.deepcopy(s['enum'][variation%len(s['enum'])])
        for union in ('oneOf','anyOf'):
            if union in s:
                for child in s[union]:
                    try:v=sample(child,variation)
                    except ValueError:continue
                    if valid(v,s):return v
        typ=s.get('type')
        if typ=='object' or 'properties' in s:return {k:sample(s['properties'][k],variation) for k in s.get('required',[]) if k in s.get('properties',{})}
        if typ=='array':
            size=max(s.get('minItems',0),int('contains' in s));v=[sample(s.get('items',True),variation+i) for i in range(size)]
            if 'contains' in s and not any(valid(i,s['contains']) for i in v):v[0]=sample(s['contains'],variation)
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
        return None
    actual_calls=0;calls_by={k:0 for k in models}
    def invoke(kind,raw,ordinal=None,raw_mode=True):
        nonlocal actual_calls
        _require_source_scope();actual_calls+=1;calls_by[kind]+=1
        if kind=='sdk':outbuf=160;work=32768
        elif kind=='raw_diagnostic':outbuf=8389120;work=33554432
        else:outbuf=1<<20;work=33554432
        s=bytearray(raw);o=bytearray(outbuf);w=bytearray(work)
        if ordinal is not None:struct.pack_into('<Q',w,0,ordinal|(1<<32 if kind=='raw_diagnostic' and raw_mode else 0));w[8:72]=catpin.encode()
        roots=[_Owner(-1,s),_Owner(-2,o),_Owner(-3,w)];m=_Machine(models[kind],10000000,128<<20,None,256)
        vals=m.invoke(m.functions['f0'],[_View(roots[0],False),_View(roots[1],True),_View(roots[2],True)]);require(bytes(s)==raw,'input source mutated');ledger=m.report('f0','returned',vals,external_roots=tuple(roots));r=vals[0];row={'kind':kind,'return_u32':r,'actual_steps':ledger['steps'],'resource_ledger':ledger['resources']}
        if kind=='sdk' and r==160:row.update(descriptor=pin(o),message_kind=q(o,8),method_role=q(o,16),tool_sdk_ordinal=q(o,56),arg_span=q(o,48),id_kind=q(o,64))
        if kind=='raw_diagnostic' and 0<r<4294967292:row['actual_schema_error']=json.loads(bytes(o[:r]));row['actual_schema_error_wire']=pin(o[:r])
        return row,bytes(o[:160] if kind=='sdk' else b'')
    def envelope(tool,arg_raw,ident):return b'{"jsonrpc":"2.0","id":'+wire(ident)+b',"method":"tools/call","params":{"name":'+wire(tool)+b',"arguments":'+arg_raw+b'}}'
    examples=[];rows=[]
    def record(case,tool,arg_raw,expected):
        args=json.loads(arg_raw);schema=tools[tool]['inputSchema'];hosted=valid(args,schema);require(hosted==expected,'original published schema fixture unexpected '+case)
        req=envelope(tool,arg_raw,case);sd,buf=invoke('sdk',req);expected_sdk=schema_deltas[tool]['sdk_ordinal'];ordinal=schema_deltas[tool]['catalog_ordinal']
        require(sd.get('message_kind')==1 and sd.get('method_role')==5 and sd.get('tool_sdk_ordinal')==expected_sdk,'actual syntax source descriptor role differs '+case);span=sd['arg_span'];require(span!=0 and req[span_at(span):span_at(span)+span_size(span)]==arg_raw,'actual SDK raw argument span differs '+case)
        observed,_=invoke('raw_diagnostic',req[span_at(span):span_at(span)+span_size(span)],ordinal,True);gen,_=invoke('canonical_generic',wire(args),ordinal)
        require((observed['return_u32']==0)==expected and (gen['return_u32']==0)==expected,'actual published input schema differ '+case)
        rows.append({'case':case,'tool':tool,'actual_request':pin(req),'actual_raw_argument':pin(arg_raw),'semantic_arguments':args,'hosted_published_schema_admitted':hosted,'sdk':sd,'current_raw_value_schema':observed,'current_canonical_value_schema':gen,'no_service_or_business_invoked':True})
        return req
    for tool,t in tools.items():
        schema=t['inputSchema'];args=sample(schema)
        if 'catalog_sha256' in args:args['catalog_sha256']=catpin
        require(valid(args,schema),'portable minimal fixture not accepted '+tool)
        req=record(tool+'_portable_schema_example',tool,wire(args),True);examples.append({'tool':tool,'catalog_role':schema_deltas[tool]['catalog_ordinal'],'sdk_role':schema_deltas[tool]['sdk_ordinal'],'synthetic_request':json.loads(req),'fixture_only_never_submit':True})
        v=copy.deepcopy(args);v['unadvertised_fixture_field']=True;record(tool+'_unadvertised_field',tool,wire(v),False)
        first=schema['required'][0];v=copy.deepcopy(args);del v[first];record(tool+'_missing_required_'+first,tool,wire(v),False)
        v=copy.deepcopy(args);v[first]=[];record(tool+'_wrong_required_type_'+first,tool,wire(v),False)
    # Actual previous input examples cover the new conditional/import/output
    # variants. Consume their complete immutable source fixtures and recheck
    # against the actual published schema rather than authoring new contracts.
    fixture_raw=git(rt,'show',PRIOR+':'+PRIOR_FIXTURES);prior_fixtures=json.loads(gzip.decompress(fixture_raw))['actual_full_schema_controls'];new_profiles=[]
    for f in prior_fixtures:
        if f['schema']!='inputSchema' or f['tool'] not in tools or f['actual_original_schema_oracle']['new12'] is not True or f['actual_original_schema_oracle']['old11'] is True:continue
        args=copy.deepcopy(f['synthetic_value']);
        if 'catalog_sha256' in args:args['catalog_sha256']=catpin
        req=record('new_profile_'+f['case'],f['tool'],wire(args),True);new_profiles.append({'case':f['case'],'tool':f['tool'],'synthetic_request':json.loads(req),'fixture_only_never_submit':True})
    # Raw Value duplicate keys are deliberately last-wins in the original
    # diagnostic selector. Canonical strict raw duplicate refusal stays intact.
    duplicate_cases=[('describe_bad_then_good', 'hia_describe',b'{"section":"unknown-fixture","section":"manifest"}',True),('describe_good_then_bad','hia_describe',b'{"section":"manifest","section":"unknown-fixture"}',False),('describe_escaped_duplicate','hia_describe',b'{"section":"unknown-fixture","\\u0073ection":"manifest"}',True),('describe_observation_duplicate','hia_describe',b'{"section":"manifest","observation_key":"bad key","observation_key":"fixture-observation"}',True)]
    slot=b'"catalog_sha256":'+wire(catpin)+b',"request_key":"fixture-request","target_slot":"fixture-slot"'
    duplicate_cases.extend((('slot_bad_then_good','hia_slot_status',b'{'+slot+b',"target_slot":"bad key","target_slot":"fixture-slot"}',True),('slot_good_then_bad','hia_slot_status',b'{'+slot+b',"target_slot":"bad key"}',False)))
    duplicates=[]
    for case,tool,raw,expected in duplicate_cases:
        record(case,tool,raw,expected);rc,_=invoke('raw_diagnostic',raw,schema_deltas[tool]['catalog_ordinal'],False);require(rc['return_u32']==4294967292,'canonical duplicate refusal changed '+case);duplicates.append({'case':case,'actual_raw_mode':rows[-1]['current_raw_value_schema'],'actual_canonical_strict_raw_duplicate_refusal':rc,'actual_value_semantics_checked':True})
    # Invalid envelope syntax tested only at the SDK source parser; never
    # dispatch or invoke any tool owner. Unknown tool must not map to HIA.
    envelope_controls=[('invalid_jsonrpc',b'{"jsonrpc":"1.0","id":1,"method":"tools/call","params":{"name":"hia_describe","arguments":{"section":"manifest"}}}'),('invalid_json',b'{"jsonrpc":"2.0"'),('duplicate_known_method',b'{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list","params":{"name":"hia_describe","arguments":{}}}'),('wrong_name_type',b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":3,"arguments":{}}}'),('wrong_arguments_type',b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hia_describe","arguments":[]}}'),('unknown_tool',b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"schema-fixture-unknown","arguments":{}}}'),('notification_not_request',b'{"jsonrpc":"2.0","method":"tools/call","params":{"name":"hia_describe","arguments":{}}}'),('invalid_utf8',b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hia_\xff","arguments":{}}}')]
    rejected=[]
    for label,raw in envelope_controls:
        r,_=invoke('sdk',raw);require(not (r.get('message_kind')==1 and r.get('method_role')==5 and (r.get('tool_sdk_ordinal',0)>0)),'invalid request unexpectedly names a live HIA schema '+label);rejected.append({'case':label,'actual_request':pin(raw),'actual_sdk_observation':r,'no_HIA_schema_selected':True})
    result={'schema':'hepta.audit.current1420-published-tool-request-input-schema-source.v1','status':'ACTUAL_PUBLIC_BOUNDED_REQUEST_SCHEMA_CONTROLS_PASS_UNINSTALLED','exact_runtime':RT,'exact_core':CORE,'author_manifest':pin(manifest_raw),'catalog':pin(catalog),'actual_published_tools_list_wire':pin(published),'actual_published_HIA_tool_count':12,'sdk_source':sdk_pin,'raw_input_diagnostic_source':diag_pin,'generic_input_schema_source':gen_pin,'all_original_public_source_observation_limits_unchanged':True,'actual_source_calls':actual_calls,'actual_calls_by_kind':calls_by,'request_schema_rows':rows,'duplicate_value_controls':duplicates,'negative_request_syntax_controls':rejected,'per_tool_published_input_schema_delta':schema_deltas,'portable_fixture_examples':examples,'new_profile_fixture_examples':new_profiles,'native_target_executed':False,'session_or_dispatch_executed':False,'P_ADMISSION_executed_or_modified':False,'bridge_or_owner_executed':False,'production_activated':False}
    out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':result['status'],'actual_source_calls':actual_calls,'actual_calls_by_kind':calls_by,'portable_examples':len(examples),'new_profile_examples':len(new_profiles),'request_schema_rows':len(rows),'duplicates':len(duplicates),'negative_request_syntax_controls':len(rejected),'input_changed_tools':[n for n,v in schema_deltas.items() if v['input_schema_changed']]},sort_keys=True),flush=True);_require_source_scope();require(not git(rt,'status','--short') and not git(core,'status','--short'),'source changed')
if __name__=='__main__':main()
