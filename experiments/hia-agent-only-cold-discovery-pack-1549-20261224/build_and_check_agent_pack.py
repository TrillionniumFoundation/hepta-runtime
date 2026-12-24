#!/usr/bin/env python3
"""Build/check deterministic agent-only HIA cold-start data. Source VM only."""
import argparse,copy,gzip,hashlib,json,subprocess,sys
from itertools import product
from pathlib import Path
CORE='50fa70272c8f5528172b644b21d3d5630890e451';TREE='7525e5bbc2edd81efe5c127950244954aa06df04'
RT='4544be62643af7116c2a59a588f685dd0dfafa7e';EVIDENCE='1874f5f2991ada82b18bb0f233ab8bdf410d4664';ETREE='37e1d479b196d77592814eb5e664a084f8711287';DISCOVERY='43b6e831d2af7dc83e83a9fbfc0fd85623c58030'
FIX='experiments/hia-current-1420-published-request-input-schema-source-20261224/PORTABLE_REQUEST_FIXTURES.json'
SCHEMA_SUMMARY='experiments/hia-current-1420-published-request-input-schema-source-20261224/PUBLIC_SUMMARY.json'
WIRE='experiments/hia-current-1420-full-discovery-source-chain-20261224/ACTUAL_DISCOVERY_SOURCE_CHAIN.legacy.json.gz'
FILES=('01_add_u32_v8.hepta','02_affine_u64_v8.hepta','03_branch_distance_v9.hepta','04_call_helper_v9.hepta','05_checked_u8_v9.hepta')
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def jsonbytes(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def require(ok,msg):
    if not ok:raise ValueError(msg)
def git(r,*args):return subprocess.check_output(['git','-C',str(r),*args])
def exact(r,rel,rev):
    raw=(r/rel).read_bytes();require(raw==git(r,'show',rev+':'+str(rel)),'exact Git blob differs '+str(rel));return raw

def main():
    p=argparse.ArgumentParser();p.add_argument('--hepta',type=Path,required=True);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--mode',choices=('write','check'),required=True);a=p.parse_args();core,rt=a.hepta.resolve(strict=True),a.runtime.resolve(strict=True);pack=Path(__file__).resolve().parent
    require(git(core,'rev-parse','HEAD').decode().strip()==CORE and git(core,'rev-parse','HEAD^{tree}').decode().strip()==TREE,'exact current Hepta #1549 required');require(git(rt,'rev-parse','HEAD').decode().strip()==RT and git(rt,'rev-parse',EVIDENCE+'^{tree}').decode().strip()==ETREE,'exact Runtime source/evidence objects required');require(not git(core,'status','--short') and not git(rt,'status','--short'),'source trees must be clean');require(not pack.is_relative_to(core) and not pack.is_relative_to(rt),'separate guide package required')
    sys.path.insert(0,str(core))
    from hepta.hia_language_registry import language_registry,mcp_schema_projection
    from hepta.hia_agent_assembly import HIAAssemblyRejected,assemble_program,assemble_program_with_map,canonicalize_assembly,render_assembly
    from hepta.hia_program import HIAProgramRejected,verify_program
    from hepta.hia_program_runtime import HIAProgramTrap,execute_program
    from hepta.hia_agent_contract import validate,check_vocabulary
    from tools.check_hia_agent_schema_sources import _require_source_scope
    _require_source_scope()
    rawreg=exact(core,'docs/HIA_LANGUAGE_REGISTRY.json',CORE);rawcat=exact(core,'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',CORE);rawproj=exact(core,'docs/HIA_MCP_SCHEMA_PROJECTION.json',CORE);reg=json.loads(rawreg);catalog=json.loads(rawcat);projection=json.loads(rawproj)
    require(jsonbytes(language_registry())==rawreg and jsonbytes(mcp_schema_projection())==rawproj,'official live registry/MCP source projection differs from checked docs')
    internal=reg['registry_sha256'];no_digest={k:v for k,v in reg.items() if k!='registry_sha256'};require(hashlib.sha256(canonical(no_digest)).hexdigest()==internal,'internal registry identity differs')
    cat_sha=pin(rawcat)['sha256'];require(cat_sha==reg['mcp']['catalog_sha256']==projection['catalog_sha256']=='f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171','current catalog identity differs')
    actual_wire=gzip.decompress(git(rt,'show',DISCOVERY+':'+WIRE));actual=json.loads(actual_wire)['result']['tools'];require(actual[:12]==[{'title':t['name'].replace('_',' ').upper(),**t} for t in catalog['tools']]==[{'title':t['name'].replace('_',' ').upper(),**t} for t in projection['tools']] and len(actual)==15,'actual Runtime discovery rows differ from current Core')
    fixtures_bytes=git(rt,'show',EVIDENCE+':'+FIX);fixtures=json.loads(fixtures_bytes);source_summary=json.loads(git(rt,'show',EVIDENCE+':'+SCHEMA_SUMMARY));require(fixtures['catalog_sha256']==cat_sha and fixtures['actual_published_tools_list_wire']==pin(actual_wire) and source_summary['actual_source_calls']==197 and source_summary['actual_published_tools_list_wire']==pin(actual_wire),'verified Runtime fixture identities differ');require(fixtures['fixture_only_never_submit_or_replace_business_authority'] is True,'portable data scope differs')
    tools={t['name']:t for t in catalog['tools']};tool_rows={};fixture_checks=[]
    for name,t in tools.items():
        check_vocabulary(t['inputSchema']);check_vocabulary(t['outputSchema']);tool_rows[name]={'input_schema_sha256':pin(canonical(t['inputSchema']))['sha256'],'output_schema_sha256':pin(canonical(t['outputSchema']))['sha256'],'required_input_fields':t['inputSchema'].get('required',[]),'optional_input_fields':sorted(set(t['inputSchema'].get('properties',{}))-set(t['inputSchema'].get('required',[]))),'annotations':t['annotations'],'fixture_reference':'PORTABLE_TOOL_FIXTURES.json#/tool_examples/'+str(list(tools).index(name))}
    require([x['tool'] for x in fixtures['tool_examples']]==list(tools) and len(fixtures['current_only_profile_examples'])==7,'complete source tool fixture coverage differs')
    for x in fixtures['tool_examples']+fixtures['current_only_profile_examples']:
        t=tools[x['tool']];req=x['synthetic_request'];require(req['jsonrpc']=='2.0' and req['method']=='tools/call' and req['params']['name']==t['name'] and x['fixture_only_never_submit'],'synthetic fixture shape differs');arg=req['params']['arguments'];validate(arg,t['inputSchema']);fixture_checks.append({'tool':t['name'],'request':pin(canonical(req)),'actual_current_hosted_schema_validation':True})
    grammar=reg['grammar'];cap=reg['capability_layers'];instruction=reg['versions']['instruction_catalog'];op_rows={d['name']:d for d in instruction['instructions']};target_fields=['profile','backend','target','isa','format','kinds','cli_kinds','assembly_core_schemas','core_schemas','default_kind','default_selected','direct_machine_code','external_assembler_used','external_linker_kinds','external_linker_used','llvm_codegen_used','self_hosted_compiler','native_execution_qualified','whole_language_self_hosted','whole_native_delivery_qualified','backend_refinement_proved','hosted_admission_and_publication','producer','required_api_options','required_cli_options','native_helper_selection','mcp_producer_available','bionic_jni_or_app_delivery_qualified','functions','blocks','effects','scalar_types','max_operations','max_parameters','results','exact_all_public_exports','limits_per_function','opcodes','input_scope']
    targets={name:{key:v[key] for key in target_fields if key in v} for name,v in reg['build_profiles'].items()};modules=[{k:v[k] for k in ('key','profile','target','core_schemas','kinds','available_in_current_source','default_selected','installed_identity_verified','release_qualified','execution_authority','requires_operator_manifest','native_core_admission','native_json_intake','whole_worker_self_hosted') if k in v} for v in reg['module_build_profiles']['profiles']]
    require(not reg['authority']['registry_grants_admission'] and not reg['authority']['registry_grants_execution'] and not cap['registry_grants_execution'] and all(not x['whole_native_delivery_qualified'] for x in targets.values()),'current registry authority boundary changed')
    # Source and target identity remain separate; screen only declared fields,
    # never claim full target admission or actual backend compilation.
    def structural(program):
        funcs=program['functions'];ops=[op for f in funcs for b in f['blocks'] for op in b['ops']];used=sorted({o['op'] for o in ops});types=sorted({v['type'] for f in funcs for v in f['params']}|{t for f in funcs for t in f['returns']}|{v['type'] for f in funcs for b in f['blocks'] for v in b['params']}|{v['type'] for op in ops for v in op['out']});effects=sorted({e for f in funcs for e in f['effects']});require(set(used)<=set(op_rows),'example opcode absent in original registry')
        rows={}
        for name,t in targets.items():
            bad=[]
            if program['schema'] not in t['core_schemas']:bad.append('Core schema not admitted by profile declaration')
            if 'opcodes' in t and not set(used)<=set(t['opcodes']):bad.append('opcode set outside declared subset')
            if 'scalar_types' in t and not set(types)<=set(t['scalar_types']):bad.append('scalar type set outside declared subset')
            if 'effects' in t and not set(effects)<=set(t['effects']):bad.append('effect set outside declared subset')
            if 'functions' in t and len(funcs)>t['functions']:bad.append('function count outside declared subset')
            if 'blocks' in t and any(len(f['blocks'])>t['blocks'] for f in funcs):bad.append('block count outside declared subset')
            if 'max_operations' in t and any(sum(len(b['ops']) for b in f['blocks'])>t['max_operations'] for f in funcs):bad.append('operation count outside declared subset')
            if 'max_parameters' in t and any(len(f['params'])>t['max_parameters'] for f in funcs):bad.append('parameter count outside declared subset')
            if 'results' in t and any(len(f['returns'])!=t['results'] for f in funcs):bad.append('result arity outside declared subset')
            rows[name]={'status':'outside_declared_subset' if bad else 'structural_screen_only_not_target_admission','reasons':bad,'actual_target_compile_or_execution':False}
        return {'core_schema':program['schema'],'functions':len(funcs),'blocks':sum(len(f['blocks']) for f in funcs),'instructions':len(ops),'types':types,'effects':effects,'opcodes':used,'target_shape_screen':rows}
    def test_vectors(name):
        u32=(0,1,2,0x7fffffff,0x80000000,0xfffffffe,0xffffffff,123456789);u64=(0,1,2,0x7fffffffffffffff,0x8000000000000000,0xfffffffffffffffe,0xffffffffffffffff,123456789123456789);u8=(0,1,2,63,127,128,254,255)
        if name==FILES[0]:return 'add',product(u32,repeat=2),lambda a,b:(a+b)&0xffffffff
        if name==FILES[1]:return 'affine',product(u64,repeat=2),lambda a,b:(3*a+b)&0xffffffffffffffff
        if name==FILES[2]:return 'distance',product(u32,repeat=2),lambda a,b:abs(a-b)
        if name==FILES[3]:return 'transform',product(u8,repeat=2),lambda a,b:(3*a+b)&255
        return 'checked_add',product(u8,repeat=2),lambda a,b:a+b if a+b<=255 else None
    example_rows=[];actual_controls=[];all_used=set();actual_calls=0;trap_calls=0
    for filename in FILES:
        raw=(pack/'examples'/filename).read_bytes();require(raw.isascii() and b'\r' not in raw and raw.endswith(b'\n'),'portable source text must be ASCII LF')
        checked,mapping=assemble_program_with_map(raw,source_name='examples/'+filename);canonicalized=canonicalize_assembly(raw,include_provenance=True);rechecked=assemble_program(canonicalized['source']);require(canonicalized['canonical_core_bytes_equal'] and not canonicalized['implicit_core_version_upgrade'] and checked.canonical_bytes==rechecked.canonical_bytes and render_assembly(checked)==canonicalized['source'],'canonical verified Core differs');require(mapping['source_sha256']==pin(raw)['sha256'] and not mapping['mapping_grants_admission'],'source map exact identity differs');require(verify_program(checked).canonical_bytes==checked.canonical_bytes,'stock immutable Core admission differs')
        shape=structural(checked.as_dict());all_used.update(shape['opcodes']);entry,inputs,oracle=test_vectors(filename);profile_rows=[]
        for args in inputs:
            actual_calls+=1;wanted=oracle(*args)
            try:
                result=execute_program(checked,entry,list(args));require(wanted is not None and result['status']=='returned' and result['result']==wanted,'independent scalar oracle differs '+filename);row={'arguments':list(args),'oracle_result':wanted,'actual':result}
            except HIAProgramTrap as trap:
                require(wanted is None and trap.code=='overflow' and trap.report['status']=='trapped','independent checked overflow oracle differs');trap_calls+=1;row={'arguments':list(args),'oracle_trap':'overflow','actual':trap.report}
            require(not row['actual']['claims']['whole_language_soundness_proved'] and not row['actual']['claims']['backend_refinement_proved'],'source runtime promoted unsupported claim');profile_rows.append(row)
        example_rows.append({'path':'examples/'+filename,'source':pin(raw),'core':pin(checked.canonical_bytes),'canonical_source':pin(canonicalized['source'].encode()),'normalization_schema':canonicalized['schema'],'source_map_schema':mapping['schema'],'source_map_nodes':len(mapping['nodes']),'stock_canonical_core_equal':True,'entry':entry,'source_shape':shape,'actual_public_vm_calls':len(profile_rows),'actual_rows':profile_rows})
    valid_source=(pack/'examples'/FILES[3]).read_bytes();branch_source=(pack/'examples'/FILES[2]).read_bytes();checked_source=(pack/'examples'/FILES[4]).read_bytes()
    bads=[('noncanonical_const',valid_source.replace(b'const 3',b'const 03')),('missing_effects',valid_source.replace(b'effects() ',b'',1)),('unknown_callee',valid_source.replace(b'call helper(x)',b'call absent(x)')),('bare_terminal_cr',valid_source.rstrip(b'\n')+b'\r'),('unknown_opcode',branch_source.replace(b'compare.lt',b'compare.unsupported')),('wrong_branch_arity',branch_source.replace(b'left(a,b)',b'left(a)')),('missing_trap_effect',checked_source.replace(b'effects(trap)',b'effects()'))]
    for name,raw in bads:
        try:assemble_program(raw)
        except (HIAAssemblyRejected,HIAProgramRejected) as err:actual_controls.append({'case':name,'actual_refusal_type':type(err).__name__,'reason':str(err),'source':pin(raw)})
        else:raise ValueError('negative source unexpectedly admitted '+name)
    ex=assemble_program((pack/'examples'/FILES[0]).read_bytes())
    for name,args in (('wrong_machine_type',[True,1]),('unsigned_underflow',[-1,0]),('wrong_arity',[1])):
        try:execute_program(ex,'add',args)
        except HIAProgramRejected as err:actual_controls.append({'case':name,'actual_refusal_type':type(err).__name__,'reason':str(err),'arguments':args})
        else:raise ValueError('negative typed entry unexpectedly admitted '+name)
    packet={'schema':'hepta.hia.agent-only-discovery-pack-capabilities.v1','source_scope':'exact official registry declaration; no installation or execution authority','core_commit':CORE,'core_tree':TREE,'registry':pin(rawreg),'registry_internal_sha256':internal,'catalog':pin(rawcat),'official_mcp_projection':pin(rawproj),'runtime_verified_catalog_wire':pin(actual_wire),'mcp':reg['mcp'],'authority':reg['authority'],'grammar':{k:grammar[k] for k in ('accepted_headers','canonical_header','core_schemas','source_text','syntax_limits','effects','parameter_types','ownership_and_release','return_loans','integer_overflow','semantic_context_inference','convenience_lowering','v2_conveniences','v1_grammar_preserved','selfhost_compiler_text_input','source_map_api','normalization_provenance_api','normalization_provenance_schema')},'core_versions':{'canonical':reg['versions']['canonical_core_schema'],'latest':reg['versions']['latest_core_schema'],'primitive':reg['versions']['primitive'],'composite_versions':reg['versions']['composite_versions'],'schemas_are_not_safety_receipts':reg['versions']['schemas_are_not_safety_receipts']},'frontend':{k:cap['frontend'][k] for k in ('assembly','native_stdio','native_assembly_core','native_assembly_renderer')},'instruction_subset_from_exact_registry':{k:op_rows[k] for k in sorted(all_used)},'terminators':instruction['terminators'],'build_profiles':targets,'module_build_profiles':modules,'module_import':reg['module_interfaces']['MCP_import'],'module_package_scope':{k:reg['module_packages'][k] for k in ('package_schema','lock_schema','MCP_import_format','network_resolution','automatic_dependency_selection','native_graph_required','max_modules','max_total_input_bytes') if k in reg['module_packages']},'machine_plans':reg['machine_plans'],'machine_proof_profiles':reg['machine_proof_profiles'],'optimized_direct_build_scope':{k:reg['optimized_direct_build'][k] for k in ('default','core_equivalence_required_before_emission','backend_refinement_proved','native_execution_qualified','loaded_bytes_bound','fallback_used','whole_native_delivery_qualified') if k in reg['optimized_direct_build']},'tools':tool_rows,'portable_examples':[{k:v for k,v in x.items() if k!='actual_rows'} for x in example_rows],'unsupported_inferences':['registry/profile is installed authority','schema grants backend/proof support','one binary runs all LAN devices','general absolute safety or universal Rust/C++ performance','Windows native loader, Bionic/JNI/APK, GPU/NPU inferred from this finite source guide'],'actual_native_target_or_service_qualified':False}
    report={'schema':'hepta.audit.agent-only-discovery-pack-stock-source-validation.v1','status':'ACTUAL_CURRENT_OFFICIAL_REGISTRY_AND_STOCK_SOURCE_VM_PASS','exact_core':CORE,'exact_core_tree':TREE,'exact_runtime_source':RT,'exact_runtime_evidence':EVIDENCE,'registry_live_exact':True,'MCP_schema_projection_live_exact':True,'actual_public_catalog_12_HIA_match':True,'current_catalog_same_as_664':True,'actual_portable_fixture_hosted_schema_checks':len(fixture_checks),'portable_fixture_checks':fixture_checks,'actual_pure_vm_calls':actual_calls,'actual_expected_checked_traps':trap_calls,'actual_returned_scalar_cases':actual_calls-trap_calls,'actual_negative_parser_or_typed_vm_controls':actual_controls,'examples':example_rows,'native_machine_code_generated':False,'native_target_executed':False,'MCP_or_business_owner_called':False,'production_activated':False}
    rawreport=jsonbytes(report);outputs={'CAPABILITIES.json':jsonbytes(packet),'PORTABLE_TOOL_FIXTURES.json':fixtures_bytes,'ACTUAL_EXAMPLE_VALIDATION.json.gz':gzip.compress(rawreport,compresslevel=9,mtime=0)}
    summary={k:v for k,v in report.items() if k not in ('examples','portable_fixture_checks')};summary.update(actual_raw_report=pin(rawreport),actual_compressed_report=pin(outputs['ACTUAL_EXAMPLE_VALIDATION.json.gz']),actual_example_details=[{k:v for k,v in r.items() if k not in ('actual_rows','source_shape')} for r in example_rows]);outputs['VALIDATION_SUMMARY.json']=jsonbytes(summary)
    deps={'schema':'hepta.hia.agent-only-pack-dependencies.v1','exact_hepta_commit':CORE,'exact_hepta_tree':TREE,'exact_runtime_source_commit':RT,'exact_runtime_evidence_commit':EVIDENCE,'exact_runtime_evidence_tree':ETREE,'exact_runtime_discovery_commit':DISCOVERY,'source_files':{'Hepta:docs/HIA_LANGUAGE_REGISTRY.json':pin(rawreg),'Hepta:docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json':pin(rawcat),'Hepta:docs/HIA_MCP_SCHEMA_PROJECTION.json':pin(rawproj),'Runtime@664:'+FIX:pin(fixtures_bytes),'Runtime@662:'+WIRE:pin(git(rt,'show',DISCOVERY+':'+WIRE))},'registry_internal_sha256':internal,'package_files':{},'check_requires_exact_clean_source_refs':True,'tool_or_execution_authority_granted':False}
    for name in ('AGENT_GUIDE.md','build_and_check_agent_pack.py')+tuple('examples/'+f for f in FILES):deps['package_files'][name]=pin((pack/name).read_bytes())
    deps['package_files'].update({name:pin(raw) for name,raw in outputs.items()});outputs['DEPENDENCIES.json']=jsonbytes(deps)
    for name,raw in outputs.items():
        f=pack/name
        if a.mode=='write':require(not f.exists(),'refuse overwrite generated pack '+name);f.write_bytes(raw)
        else:require(f.read_bytes()==raw,'generated pack/deterministic evidence differs '+name)
    print(json.dumps({'status':report['status'],'mode':a.mode,'registry':pin(rawreg),'catalog':pin(rawcat),'actual_portable_fixture_hosted_schema_checks':len(fixture_checks),'actual_pure_vm_calls':actual_calls,'actual_expected_checked_traps':trap_calls,'actual_negative_parser_or_typed_vm_controls':len(actual_controls),'actual_examples':len(example_rows),'deterministic_files':len(outputs)},sort_keys=True),flush=True);_require_source_scope();require(not git(core,'status','--short') and not git(rt,'status','--short'),'source trees changed')
if __name__=='__main__':main()
