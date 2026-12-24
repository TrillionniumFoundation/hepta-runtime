#!/usr/bin/env python3
"""Complete-schema differential sample replay with real borrowed Core VM calls."""
import argparse
from copy import deepcopy
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from author_compact_schema_profiles import RT,CORE,OLD,NEW,FILES,PROFILES,NAMES,pin,git,require,select_role

BASE='909e2f97163cd7bc887783143926857a63f56774'
FIXTURES='experiments/hia-current-1420-typed-catalog-delta-20261224/TYPED_CATALOG_DELTA_AND_SOURCE_SCHEMA_CONTROLS.json.gz'
LIMIT=10_000_000


def wire(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()

def main():
    p=argparse.ArgumentParser()
    for name in ('runtime','hepta','old','current','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();rt,core,old,current,out=(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.old.resolve(strict=True),a.current.resolve(strict=True),a.output.absolute())
    require(git(rt,'rev-parse','HEAD').decode().strip()==RT and git(core,'rev-parse','HEAD').decode().strip()==CORE,'exact source pins required')
    require(not out.exists() and out.parent.resolve(strict=True)==out.parent and not out.is_relative_to(rt) and not out.is_relative_to(core),'fresh outside-source output required')
    sys.path.insert(0,str(core))
    from hepta.hia_program_runtime import _Machine,_Owner,_View
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_agent_contract import AgentRejected,validate
    from tools.check_hia_agent_schema_sources import _require_source_scope
    _require_source_scope()
    sources={};catalogs={};tools={};programs={}
    for profile,path,catalog_path,expected in (('historical11',old,'hia/src/mcp/hia_tool_catalog.json',OLD),('current1420_12',current,'src/mcp/hia_tool_catalog.json',NEW)):
        manifest=json.loads((path/'PROFILE.json').read_bytes());require(manifest['profile']==profile,'wrong explicit source bundle')
        require(manifest['catalog']['sha256']==expected,'wrong bundle catalog pin')
        catalogs[profile]=(rt/catalog_path).read_bytes();require(pin(catalogs[profile])==manifest['catalog'],'catalog bytes differ')
        tools[profile]={r['name']:r for r in json.loads(catalogs[profile])['tools']}
        for k,name in FILES.items():
            raw=(path/(name+'.hepta')).read_bytes();require(pin(raw)==manifest['complete_schema_sources'][k]['generated_source'],'schema source bytes differ')
            programs[profile,k]=assemble_program(raw)
        sources[profile]=manifest
    def valid(value,schema):
        try:validate(value,schema);return True
        except AgentRejected:return False
    def sample(s,variation=0):
        if s is True:return None
        if s is False:raise ValueError('false schema has no example')
        if 'const' in s:return deepcopy(s['const'])
        if 'enum' in s:return deepcopy(s['enum'][variation%len(s['enum'])])
        for union in ('oneOf','anyOf'):
            if union in s:
                for child in s[union]:
                    try:v=sample(child,variation)
                    except ValueError:continue
                    if valid(v,s):return v
        typ=s.get('type')
        if typ=='object' or 'properties' in s:return {k:sample(s['properties'][k],variation) for k in s.get('required',[]) if k in s.get('properties',{})}
        if typ=='array':
            n=max(s.get('minItems',0),int('contains' in s));v=[sample(s.get('items',True),variation+i) for i in range(n)]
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
    compressed=git(rt,'show',BASE+':'+FIXTURES)
    original=json.loads(gzip.decompress(compressed))
    fixtures=original['actual_full_schema_controls'];require(len(fixtures)==59,'original fixture count differs')
    extra=[]
    for profile,records in tools.items():
        for tool,r in records.items():
            x=sample(r['inputSchema']);require(valid(x,r['inputSchema']),'cannot make admitted input fixture '+profile+' '+tool)
            extra.append({'case':profile+'_'+tool+'_complete_input_sample','schema':'inputSchema','synthetic_value':x,'tool':tool})
            bad={**x,'test_unknown_field':True} if isinstance(x,dict) else ['bad']
            require(not valid(bad,r['inputSchema']),'additional input unexpectedly valid');extra.append({'case':profile+'_'+tool+'_unknown_input_field','schema':'inputSchema','synthetic_value':bad,'tool':tool})
            schema=r['outputSchema'];props=schema['properties']
            completed={'contract_version':sample(props['contract_version']),'request_id':sample(props['request_id']),'status':'completed','result':sample(props['result'])}
            if tool=='hia_verify':
                for check in completed['result']['checks']:check['status']='not_run'
            if tool=='hia_slot_status':
                completed['result'].update(current={'generation':'0','epoch':'0'},active_artifact=None,context=None)
                completed['result']['native_observation'].update(journal=None,slot_ledger=None)
            require(valid(completed,schema),'cannot make admitted output fixture '+profile+' '+tool)
            extra.append({'case':profile+'_'+tool+'_complete_output_sample','schema':'outputSchema','synthetic_value':completed,'tool':tool})
            if tool=='hia_slot_status':
                present=deepcopy(completed);present['result'].update(present=True,
                    active_artifact={'id':'schema-fixture','sha256':'0'*64,'uri':'hia://artifacts/schema-fixture'},context='schema-fixture')
                for n,count in [('zero',0),('max_u64',(1<<64)-1),('past_u64',1<<64),('half_integer',1.5),('exact_float_integer',2.0),('negative',-1)]:
                    variant=deepcopy(present);variant['result']['in_flight_leases']=count
                    extra.append({'case':'slot_present_'+n,'schema':'outputSchema','synthetic_value':variant,'tool':tool})
            invalid=deepcopy(completed);invalid['test_unknown_field']=True;require(not valid(invalid,schema),'additional output unexpectedly valid');extra.append({'case':profile+'_'+tool+'_unknown_output_field','schema':'outputSchema','synthetic_value':invalid,'tool':tool})
    # Deduplicate identical values but keep every named source assertion in its
    # own rows. No actual artifacts or owner state are touched.
    result_cache={};calls=0;rows=[];mismatches=[]
    def invoke(profile,kind,role,raw,catalog=None,raw_mode=False):
        nonlocal calls
        key=(profile,kind,role,raw,catalog,raw_mode)
        if key in result_cache:return result_cache[key]
        _require_source_scope();calls+=1
        w=bytearray(32<<20);o=bytearray(8389120 if kind=='diagnostic' else 1<<20)
        digest=catalog if catalog is not None else sources[profile]['catalog']['sha256']
        struct.pack_into('<Q',w,0,role|((1<<32) if raw_mode else 0));w[8:72]=digest.encode()
        s=bytearray(raw);roots=[_Owner(-1,s),_Owner(-2,o),_Owner(-3,w)]
        machine=_Machine(programs[profile,kind],LIMIT,128<<20,None,256)
        views=[_View(roots[0],False),_View(roots[1],True),_View(roots[2],True)]
        values=machine.invoke(machine.functions['f0'],views)
        require(all(v.active for v in views) and bytes(s)==raw,'source borrow changed')
        ledger=machine.report('f0','returned',values,external_roots=tuple(roots))
        ret=values[0]
        row={'kind':kind,'role':role,'return_u32':ret,'steps':ledger['steps'],'resource_ledger':ledger['resources'],'accepted':ret==0}
        if kind=='diagnostic' and 0<ret<4294967292:
            row['diagnostic']=json.loads(bytes(o[:ret]));row['diagnostic_wire']=pin(o[:ret])
        result_cache[key]=row
        if calls%20==0:print('ACTUAL_VM_CALLS',calls,flush=True)
        return row
    for fixture in fixtures+extra:
        tool,field,value=fixture['tool'],fixture['schema'],fixture['synthetic_value'];raw=wire(value)
        row={'case':fixture['case'],'tool':tool,'schema':field,'payload':pin(raw),'profile_results':{}}
        for profile,records in tools.items():
            if tool not in records:
                try:select_role(profile,tool,'input')
                except ValueError:pass
                else:raise ValueError('undeclared tool route accepted')
                row['profile_results'][profile]={'declared':False,'accepted':False}
                continue
            correct=valid(value,records[tool][field]);area='input' if field=='inputSchema' else 'output'
            if 'actual_original_schema_oracle' in fixture:
                require(fixture['actual_original_schema_oracle'][('old11' if profile=='historical11' else 'new12')]==correct,'hosted original fixture changed')
            kind,role=select_role(profile,tool,area)
            routes=[invoke(profile,kind,role,raw)]
            if area=='input':routes.append(invoke(profile,'diagnostic',role,raw))
            for result in routes:
                if result['accepted']!=correct:mismatches.append({'case':fixture['case'],'profile':profile,'expected':correct,'actual':result})
            row['profile_results'][profile]={'declared':True,'hosted_full_schema':correct,'source_routes':routes}
        rows.append(row)
    # Role/cardinality and pin refusals through the complete actual source,
    # including verify's separate response schema and all profile boundaries.
    guards=[]
    raw=wire({'section':'manifest'})
    for profile in tools:
        maxrole=len(tools[profile]);other=NEW if profile=='historical11' else OLD
        for kind in FILES:
            for role,digest in ((0,None),(maxrole+1,None),(1,other),(1,'0'*64)):
                rc=invoke(profile,kind,role,raw,catalog=digest)
                require(rc['return_u32']==4294967293,'invalid profile/pin source guard did not refuse')
                guards.append({'profile':profile,'catalog_pin':digest,'result':rc})
        rc=invoke(profile,'response',7,raw);require(rc['return_u32']==4294967293,'ordinary role7 ambiguity not refused')
        guards.append({'profile':profile,'old_ordinary_verify_role_refused':rc})
    for tool in ('hia_slot_status','hia_verify'):
        for area in ('input','diagnostic','output'):
            if tool=='hia_slot_status':require(select_role('current1420_12',tool,area)[1]==12,'slot ordinal differs')
            else:require(select_role('current1420_12',tool,area)==('verify' if area=='output' else area,7),'verify selected source differs')
    report={'schema':'hepta.audit.explicit-current-compact-schema-profile-source-vm-controls.v1','status':'SOURCE_VM_PARITY_PASS_UNSELECTED' if not mismatches else 'SOURCE_VM_PARITY_MISMATCH_UNSELECTED','prior_fixture_input':pin(compressed),'source_profiles':{p:pin(wire(v)) for p,v in sources.items()},'prior_full_schema_fixture_count':len(fixtures),'additional_fixture_count':len(extra),'actual_unique_source_vm_calls':calls,'guard_count':len(guards),'mismatches':mismatches,'rows':rows,'guards':guards,'native_target_executed':False,'production_activated':False,'ordinary_compact_config_validator_replaced':False,'service_route_registered':False,'owner_installed':False}
    out.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k not in ('rows','guards','source_profiles','mismatches')},sort_keys=True),flush=True)
    print('MISMATCHES',[(m['case'],m['profile'],m['expected'],m['actual']['kind'],m['actual']['return_u32']) for m in mismatches],flush=True)
    require(not git(rt,'status','--short') and not git(core,'status','--short'),'source trees changed')
    _require_source_scope()
    if mismatches:raise ValueError('actual source VM differential parity mismatch, no selected schema candidate')

if __name__=='__main__':main()
