#!/usr/bin/env python3
"""Bind existing dedicated proof schema source interface; no real child/effect."""
import argparse,ast,gzip,hashlib,json,struct,subprocess,sys
from pathlib import Path
RT='4544be62643af7116c2a59a588f685dd0dfafa7e'
CORE='9a82b6d732ea3458b25f44ca1c5e7a611d092e07'
CATALOG='f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171'
PRIOR='909e2f97163cd7bc887783143926857a63f56774'
FIXTURES='experiments/hia-current-1420-typed-catalog-delta-20261224/TYPED_CATALOG_DELTA_AND_SOURCE_SCHEMA_CONTROLS.json.gz'
PREFIX='hia/authoring/public_hia_service_current_1420/'
def require(b,m):
    if not b:raise ValueError(m)
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def git(r,*a):return subprocess.check_output(['git','-C',str(r),*a])
def exact(r,p,ref):
    b=(r/p).read_bytes();require(b==git(r,'show',ref+':'+p),'exact source blob differs '+p);return b
def wire(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def q(w,n):return struct.unpack_from('<Q',w,n)[0]
def setq(w,n,v):struct.pack_into('<Q',w,n,v)
def bind(w,slot,offset,size):struct.pack_into('<2Q',w,slot,offset,size)

def main():
    p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path,required=True);p.add_argument('--hepta',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    rt,core,out=a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.output.absolute()
    require(git(rt,'rev-parse','HEAD').decode().strip()==RT and git(core,'rev-parse','HEAD').decode().strip()==CORE,'exact source pair required')
    require(not git(rt,'status','--short') and not git(core,'status','--short'),'clean source required')
    require(out.parent.resolve(strict=True)==out.parent and not out.exists() and not out.is_relative_to(rt) and not out.is_relative_to(core),'fresh outside-source output required')
    sys.path.insert(0,str(core))
    from hepta.hia_program_runtime import _Machine,_Owner,_View
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    from hepta.hia_agent_contract import AgentRejected,validate
    from tools import generate_hia_mcp_job_bridge as bridge,generate_hia_mcp_job_bridge_result as result_author,generate_hia_mcp_service as service,generate_hia_mcp_service_dispatch as dispatch_author,generate_hia_mcp_service_transport as transport_author,generate_hia_mcp_service_bootstrap as bootstrap,generate_hia_controller_stdio_packer as stdio,generate_hia_agent_schema as schema_author
    from tools.generate_hia_mcp_job_bridge_common import C,SLOT
    from tools.check_hia_agent_schema_sources import _require_source_scope,partition_route
    _require_source_scope()
    manifest=exact(rt,'hia/native/public_hia_service_current_1420_sources.json',RT);admitted=json.loads(manifest)['files']
    catalog=exact(rt,'src/mcp/hia_tool_catalog.json',RT)
    require(catalog==exact(core,'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',CORE)==exact(rt,PREFIX+'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',RT) and pin(catalog)['sha256']==CATALOG,'exact catalog differs')
    def source(name,retained=True):
        path='examples/hia_bootstrap/'+name+'.hepta';raw=exact(core,path,CORE)
        if retained:
            require(raw==exact(rt,PREFIX+path,RT) and pin(raw)=={k:admitted[path][k] for k in ('bytes','sha256')},'retained source differs '+name)
        return raw
    def authored(name,pseudo,author):
        raw=source(name);produced=render_assembly(author.document(pseudo,name)).encode();require(produced==raw,'original author replay differs '+name)
        names={n.name:'f'+str(i) for i,n in enumerate(ast.parse(pseudo).body)}
        return assemble_program(raw),names,pin(raw)
    br,names,br_pin=authored('mcp_job_bridge_result',result_author.source(),bridge)
    dp,dnames,dp_pin=authored('mcp_service_dispatch',dispatch_author.source(),service)
    tp,tnames,tp_pin=authored('mcp_service_transport',transport_author.source(),service)
    jraw=source('mcp_job_bridge_json');require(render_assembly(bridge.document(bridge.json_source(),'mcp_job_bridge_json')).encode()==jraw,'complete original bridge JSON replay differs')
    json_model=assemble_program(jraw)
    proof_raw=source('agent_verify_response_schema',False);ordinary_raw=source('agent_response_schema')
    require(render_assembly(schema_author.document(raw=catalog,profile='verify')).encode()==proof_raw and render_assembly(schema_author.document(raw=catalog,profile='response')).encode()==ordinary_raw,'original output schema full replay differs')
    proof=assemble_program(proof_raw);ordinary=assemble_program(ordinary_raw)
    require('examples/hia_bootstrap/agent_verify_response_schema.hepta' not in admitted and service.COMPANIONS['output_schema']=='examples/hia_bootstrap/agent_response_schema.hepta','local service role inventory differs')
    packer_raw=source('controller_stdio_packer',False);require(stdio.render().encode()==packer_raw,'original stdio packer differs')
    require(stdio.MODES['mcp-proof-schema']==stdio.MODES['mcp-response-schema']==stdio.SCHEMA_MODE==6 and stdio.SCHEMA_HEADER==72,'shared counted schema ABI differs')
    prefix,call=stdio.template(stdio.SCHEMA_MODE)
    # Exact source-generated wrapper bytes contain the original nine-word
    # control-header copy and +72 source pointer, then return one zero-extended
    # u32 result word. Never execute or synthesize a native image here.
    require(bytes.fromhex('4c89e6b909000000f348a5498d7c2448498d75b8') in prefix,'mode6 original header-copy instruction bytes differ')
    require(bytes.fromhex('89c04989064c89f6ba08000000') in prefix,'mode6 one-word stdout instruction bytes differ')
    require(len(bootstrap.ROLES)==19 and bootstrap.ROLES[14]=='hia-agent-mcp-response-schema' and bootstrap.ROLES[15]=='hia-agent-mcp-proof-schema','controller external proof role differs')
    par=partition_route(proof_raw,'agent_verify_response_schema');require(par['exact_complete_body_binding'] and par['parts']==4 and not par['native_target_executed'],'proof schema source partition differs')
    calls=0
    def execute(program,name,args,roots):
        nonlocal calls
        _require_source_scope();calls+=1;machine=_Machine(program,10000000,128<<20,None,256)
        vals=machine.invoke(machine.functions[name],args)
        require(all(x.active for x in args if isinstance(x,_View)),'borrow expired in source model')
        ledger=machine.report(name,'returned',vals,external_roots=tuple(roots))
        return vals[0],{'entry':name,'returned':vals[0],'steps':ledger['steps'],'resources':ledger['resources']}
    def child_call(program,frame):
        require(74<=len(frame)<=stdio.INPUT_MAX+72,'stdio source-only frame extent differs')
        # Explicit modeled *data* ABI only; original adapter bytes are bound
        # above. Actual source payload is exactly the bridge-generated bytes.
        s=bytearray(frame[72:]);w=bytearray(stdio.SCHEMA_ARENA_BYTES);w[:72]=frame[:72];o=bytearray(4<<20)
        roots=[_Owner(-1,s),_Owner(-2,o),_Owner(-3,w)]
        ret,row=execute(program,'f0',[_View(roots[0],False),_View(roots[1],True),_View(roots[2],True)],roots)
        require(bytes(s)==frame[72:],'modeled input data modified')
        return struct.pack('<Q',ret),row
    maps=[];expected=(16,17,0,1,2,3,4,18,9,14,19,15)
    for i in range(14):
        got,dr=execute(dp,dnames['bridge_role'],[i],[]);other,tr=execute(tp,tnames['bridge_role'],[i],[])
        truth=expected[i] if i<12 else (1<<64)-1
        require(got==other==truth,'dispatch vs transport role mismatch')
        maps.append({'index':i,'controller_role_index':truth,'controller_member':bootstrap.ROLES[truth] if truth<19 else 'ssh' if truth==19 else None,'dispatch':dr,'transport':tr})
    catalog_bytes=CATALOG.encode();N=(1<<64)-1
    def fresh_state(ordinal,raw,phase501=True):
        # The real borrowed full 256MiB bridge state, no live owner. Controlled
        # private fixture represents only terminal schema handoff, not actual
        # terminal proof: child9 is not executed and no effect is replayed.
        w=bytearray(C['STATE_BYTES']);s=bytearray(b'source-only');o=bytearray([0xa5])*128
        setq(w,0,501);setq(w,16,5);setq(w,888,ordinal);setq(w,600,0);setq(w,608,0)
        setq(w,624,len(raw)+8);setq(w,C['CHILD_OUT'],len(raw));w[C['CHILD_OUT']+8:C['CHILD_OUT']+8+len(raw)]=raw
        w[4096:4160]=catalog_bytes;bind(w,SLOT['catalog'],4096,64)
        for at in (C['FINISH'],C['CHILD_IN'],C['CHILD_OUT'],C['ARENA'],C['SCRATCH']):w[at-16:at]=b'\x5a'*16
        roots=[_Owner(-1,s),_Owner(-2,o),_Owner(-3,w)];return w,s,o,roots
    def result_step(roots):return execute(br,'f0',[_View(roots[0],False),_View(roots[1],True),_View(roots[2],True)],roots)
    def schema_frame(ordinal,raw):
        w,s,o,roots=fresh_state(ordinal,raw);ret,row=result_step(roots)
        require(ret==6 and q(w,16)==4 and q(w,0)==0 and q(w,512)==5 and q(w,520)==502 and q(w,544)==8 and q(w,552)==0 and q(w,560)==10000000000 and q(w,568)==N,'original phase501 descriptor differs')
        child=q(w,528);size=q(w,536);frame=bytes(w[C['CHILD_IN']:C['CHILD_IN']+size]);role=12 if ordinal==13 else 3 if ordinal==12 else ordinal
        require(child==(12 if ordinal==7 else 10) and frame==struct.pack('<Q',role)+catalog_bytes+raw and bytes(w[C['FINISH']:C['FINISH']+len(raw)])==raw,'exact original schema route/frame differs')
        require(q(w,SLOT['response'])==C['FINISH'] and q(w,SLOT['response']+8)==len(raw) and q(w,2168)==1,'original response custody fields differ')
        require(all(w[at-16:at]==b'\x5a'*16 for at in (C['FINISH'],C['CHILD_IN'],C['CHILD_OUT'],C['ARENA'],C['SCRATCH'])),'source model underflow canary changed')
        return w,s,o,roots,frame,child,role,row
    # Exhaust the complete old bridge ordinal domain and the appended slot
    # status ordinal. These are pure route descriptor observations, not actual
    # operations, and the selected source receives only a synthetic empty JSON.
    ordinals=[]
    for ordinal in range(1,14):
        w,s,o,roots,frame,child,role,row=schema_frame(ordinal,b'{}')
        ordinals.append({'bridge_ordinal':ordinal,'child_role':child,'schema_role':role,'schema_receipt':row,'frame':pin(frame)})
        del w,s,o,roots
    fixture_raw=git(rt,'show',PRIOR+':'+FIXTURES);records=json.loads(gzip.decompress(fixture_raw))['actual_full_schema_controls'];cases=[r for r in records if r['tool']=='hia_verify' and r['schema']=='outputSchema']
    require(len(cases)==17,'prior proof fixture count differs')
    output_schema=next(t['outputSchema'] for t in json.loads(catalog)['tools'] if t['name']=='hia_verify');rows=[]
    for item in cases:
        raw=wire(item['synthetic_value']);accepted=item['actual_original_schema_oracle']['new12'];expect=True
        try:validate(item['synthetic_value'],output_schema)
        except AgentRejected:expect=False
        require(accepted==expect,'original hosted proof fixture differs')
        w,s,o,roots,frame,child,role,row=schema_frame(7,raw)
        actual_word,actual=child_call(proof,frame);ordinary_word,ordinary_result=child_call(ordinary,frame)
        require((q(actual_word,0)==0)==expect and q(ordinary_word,0)==4294967293,'dedicated vs ordinary schema result differs')
        # Only in-memory return-envelope model. We produce actual schema return
        # bytes and feed them to original bridge continuation. No child process
        # or terminal proof, pending request, syscall or transport is executed.
        setq(w,0,502);setq(w,16,5);setq(w,600,0);setq(w,608,0);setq(w,624,len(actual_word));w[C['CHILD_OUT']:C['CHILD_OUT']+8]=actual_word
        cont,continuation=result_step(roots)
        case={'case':item['case'],'synthetic_payload':pin(raw),'hosted_schema_acceptance':expect,'phase501':row,'actual_frame':pin(frame),'child_role':child,'schema_role':role,'dedicated_schema':actual,'ordinary_schema_role7_refusal':ordinary_result,'actual_dedicated_return_word':actual_word.hex(),'phase502':continuation}
        if expect:
            require(cont==4 and q(w,0)==503,'valid dedicated result did not produce original JSON decode descriptor')
            desc=struct.unpack_from('<6Q',o,0)
            require(desc==(C['FINISH'],len(raw),C['ARENA'],C['ARENA_BYTES'],C['SCRATCH'],C['SCRATCH_BYTES']),'actual source JSON descriptor differs')
            # Mirror the original assembly dispatch *data* layout, with actual
            # exact bridge JSON source model. No syscall adapter executes.
            sb=bytearray(w[desc[0]:desc[0]+desc[1]]);ob=bytearray(w[desc[2]:desc[2]+desc[3]]);wb=bytearray(w[desc[4]:desc[4]+desc[5]])
            jr=[_Owner(-11,sb),_Owner(-12,ob),_Owner(-13,wb)]
            status,jrow=execute(json_model,'f0',[_View(jr[0],False),_View(jr[1],True),_View(jr[2],True)],jr)
            require(status<4294967292 and bytes(sb)==raw,'exact bridge JSON source refused accepted proof')
            # Return actual owner buffers and result, never recreated response.
            w[desc[2]:desc[2]+desc[3]]=ob;w[desc[4]:desc[4]+desc[5]]=wb;setq(w,8,status)
            finish,frow=result_step(roots)
            require(finish==6 and q(w,16)==0 and q(w,0)==900 and q(w,704)==C['FINISH'] and q(w,712)==len(raw) and bytes(w[q(w,704):q(w,704)+q(w,712)])==raw,'valid proof source finish bytes differ')
            case.update(actual_json_source=jrow,phase503=frow,finish_descriptor_only=True,finish_payload=pin(bytes(w[q(w,704):q(w,704)+q(w,712)])))
            del sb,ob,wb,jr
        else:
            require(cont==6 and q(w,16)==4 and q(w,520)==601 and q(w,528)==1 and q(w,2160)==4 and q(w,712)==0,'negative proof source crossed finish boundary')
            case['refusal_pending_descriptor_only']=True
        require(bytes(s)==b'source-only','bridge source input changed');rows.append(case);print('VERIFY_SOURCE_CASE',item['case'],expect,'calls',calls,flush=True)
        del w,s,o,roots
    report={'schema':'hepta.audit.current1420-dedicated-proof-schema-bridge-source-interface.v1','status':'ACTUAL_SOURCE_INTERFACE_PASS_UNSELECTED','runtime_source':RT,'core_source':CORE,'catalog':pin(catalog),'author_manifest':pin(manifest),'sources':{'bridge_result':br_pin,'service_dispatch':dp_pin,'service_transport':tp_pin,'bridge_json':pin(jraw),'dedicated_schema':pin(proof_raw),'ordinary_schema':pin(ordinary_raw),'counted_stdio_packer':pin(packer_raw)},'mode6_original_template_prefix':pin(prefix),'mode6_call_offset':call,'modeled_counted_stdio_frame_header_bytes':72,'modeled_counted_stdio_stdout_bytes':8,'existing_controller_members':19,'existing_bridge_children':12,'existing_dedicated_proof_child':12,'existing_controller_proof_member_index':15,'ordinary_schema_child':10,'ordinary_controller_member_index':14,'dedicated_schema_role':7,'complete_dedicated_source_partition':par,'proof_schema_local_service_pure_role_absent':True,'service_role_capacity_expanded':False,'actual_fixture_handoff_state_bytes':C['STATE_BYTES'],'original_fixture_input':pin(fixture_raw),'actual_source_vm_calls':calls,'scalar_role_table_rows':maps,'ordinary_bridge_ordinal_rows':ordinals,'positive_fixture_count':sum(x['hosted_schema_acceptance'] for x in rows),'negative_fixture_count':sum(not x['hosted_schema_acceptance'] for x in rows),'fixture_rows':rows,'native_child_started':False,'native_target_executed':False,'terminal_proof_executed':False,'transport_executed':False,'pending_owner_executed':False,'actual_business_or_release_qualified':False,'production_activated':False}
    out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in report.items() if k not in ('scalar_role_table_rows','ordinary_bridge_ordinal_rows','fixture_rows','complete_dedicated_source_partition','sources')},sort_keys=True),flush=True)
    require(not git(rt,'status','--short') and not git(core,'status','--short'),'source trees changed');_require_source_scope()

if __name__=='__main__':main()
