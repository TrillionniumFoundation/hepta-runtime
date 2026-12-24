#!/usr/bin/env python3
"""Actual original source-model full discovery chain; never starts service/child."""
import argparse,ast,gzip,hashlib,json,struct,subprocess,sys,time
from pathlib import Path
RT='4544be62643af7116c2a59a588f685dd0dfafa7e';CORE='9a82b6d732ea3458b25f44ca1c5e7a611d092e07';BASE='d4b3e90d559e5d422cf588cabe9f76218a775d00'
PREFIX='experiments/hia-current-1420-full-catalog-wire-source-reference-20261224/'
RETAINED='hia/authoring/public_hia_service_current_1420/'
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def require(b,m):
    if not b:raise ValueError(m)
def git(r,*args):return subprocess.check_output(['git','-C',str(r),*args])
def exact(r,rel,rev):
    raw=(r/rel).read_bytes();require(raw==git(r,'show',rev+':'+str(rel)),'exact source blob differs '+str(rel));return raw
def q(w,off):return struct.unpack_from('<Q',w,off)[0]
def setq(w,off,v):struct.pack_into('<Q',w,off,v)
def message(method,params=None,ident=0):
    result={'jsonrpc':'2.0','method':method}
    if ident is not None:result['id']=ident
    if params is not None:result['params']=params
    return json.dumps(result,ensure_ascii=False,separators=(',',':')).encode()

def main():
    p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path,required=True);p.add_argument('--hepta',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();rt,core,out=a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.output.absolute();require(out.parent.resolve(strict=True)==out.parent and not out.exists() and not out.is_relative_to(rt) and not out.is_relative_to(core),'fresh output required');require(git(rt,'rev-parse','HEAD').decode().strip()==RT and git(core,'rev-parse','HEAD').decode().strip()==CORE,'exact source pair required');require(not git(rt,'status','--short') and not git(core,'status','--short'),'clean source required')
    sys.path.insert(0,str(core));from hepta.hia_program_runtime import _Machine,_Owner,_View,HIAProgramBudgetExceeded
    from hepta.hia_program import HIAProgramRejected
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    from tools import generate_hia_mcp_service as service,generate_hia_mcp_service_setup as setup_author,generate_hia_mcp_service_stream as stream_author,generate_hia_mcp_service_dispatch as dispatch_author,generate_hia_mcp_service_session as session_author,generate_hia_mcp_sdk_request as sdk_author,generate_hia_mcp_canonical as canonical_author
    from tools.generate_hia_mcp_service_owner_common import C,SLOT
    from tools.check_hia_agent_schema_sources import _require_source_scope
    _require_source_scope();manifest_raw=exact(rt,'hia/native/public_hia_service_current_1420_sources.json',RT);manifest=json.loads(manifest_raw)['files'];source_pins={}
    def selected(name,rendered):
        rel='examples/hia_bootstrap/'+name+'.hepta';raw=exact(core,rel,CORE);require(raw==exact(rt,RETAINED+rel,RT)==rendered and pin(raw)=={k:manifest[rel][k] for k in ('bytes','sha256')},'retained exact author source differs '+name);source_pins[name]=pin(raw);return assemble_program(raw)
    owners={}
    for name,author in (('mcp_service_setup',setup_author),('mcp_service_stream',stream_author),('mcp_service_dispatch',dispatch_author)):
        owners[name]=selected(name,render_assembly(service.document(author.source(),name)).encode())
    owners['mcp_service_session']=selected('mcp_service_session',session_author.render().encode())
    owners['mcp_sdk_request']=selected('mcp_sdk_request',sdk_author.render().encode())
    owners['mcp_canonical']=selected('mcp_canonical',canonical_author.render().encode())
    require(C['W_CANONICAL']==canonical_author.WORKSPACE_BYTES and C['W_SESSION']==session_author.WORKSPACE_BYTES,'original role ABI differs')
    raw_catalog=exact(core,'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',CORE);require(raw_catalog==exact(rt,'src/mcp/hia_tool_catalog.json',RT),'catalog source pair differs')
    known=gzip.decompress(git(rt,'show',BASE+':'+PREFIX+'EXPLICIT_FULL_SOURCE_ACTUAL.wire.json.gz'));baseline=json.loads(git(rt,'show',BASE+':'+PREFIX+'EXPLICIT_FULL_SOURCE_ACTUAL.json'));require(pin(known)==baseline['projected'] and baseline['catalog']==pin(raw_catalog) and len(json.loads(known)['tools'])==12,'actual previous catalog source output differs')
    expected_tools=[{'title':row['name'].replace('_',' ').upper(),**row} for row in json.loads(raw_catalog)['tools']];require(json.loads(known)=={'tools':expected_tools},'actual prior projection complete typed rows differ')
    def extraction():
        # Independent original-source literal extraction for exact metadata
        # definitions; no execution of owner code or external publication.
        orig=exact(core,'tools/generate_hia_mcp_service_dispatch.py',CORE);tree=ast.parse(orig);fun=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='source');assign={x.targets[0].id:x.value for x in fun.body if isinstance(x,ast.Assign) and len(x.targets)==1 and isinstance(x.targets[0],ast.Name)}
        hist=ast.literal_eval(assign['history_tool'])
        def derive_metadata(name):
            arc=assign[name];require(isinstance(arc,ast.Call) and isinstance(arc.func,ast.Name) and arc.func.id=='dict' and len(arc.args)==1 and isinstance(arc.args[0],ast.Name) and arc.args[0].id=='history_tool','original metadata derivation differs');return {**hist,**{kw.arg:ast.literal_eval(kw.value) for kw in arc.keywords}}
        archive,usage=derive_metadata('archive_tool'),derive_metadata('usage_tool')
        require([x['name'] for x in (hist,archive,usage)]==['request_history','request_archive','usage_stats'],'original private metadata tool domain differs')
        return [hist,archive,usage]
    metadata_tools=extraction();calls=0
    def run(name,payload,outbuf,workspace,limit=10000000):
        nonlocal calls
        _require_source_scope();calls+=1;roots=[_Owner(-1,payload),_Owner(-2,outbuf),_Owner(-3,workspace)];views=[_View(roots[0],False),_View(roots[1],True),_View(roots[2],True)];m=_Machine(owners[name],limit,64<<20,None,256);started=time.monotonic()
        initial=pin(payload)
        try:values=m.invoke(m.functions['f0'],views)
        except HIAProgramBudgetExceeded as err:return None,{'model':name,'actual_budget_refusal':str(err),'steps':m.steps,'limit':limit,'elapsed_seconds':time.monotonic()-started,'raw_resources':m.resources(),'formal_observation_admitted':False}
        require(all(v.active for v in views) and pin(payload)==initial,'actual source input changed')
        try:obs=m.report('f0','returned',values,external_roots=tuple(roots));formal=True;reason=None;require(limit<=10000000,'oversized formal receipt unexpectedly admitted')
        except HIAProgramRejected as err:
            require(limit>10000000 and 'invalid explicit evaluator limits' in str(err),'unexpected formal source observation refusal');formal=False;reason=str(err)
        return values[0],{'model':name,'returned':values[0],'steps':m.steps,'limit':limit,'elapsed_seconds':time.monotonic()-started,'raw_resources':m.resources(),'formal_observation_admitted':formal,'actual_formal_observation_refusal':reason}
    state=bytearray(C['STATE_BYTES']);external=bytearray(b'explicit-source-only-discovery');plan=bytearray(128)
    def advance(name,phase,result,module):
        setq(state,0,phase);setq(state,8,result);setq(state,16,module)
        return run(name,external,plan,state)
    def pure_data(descriptor,role,limit=10000000):
        p_role,src,n,dst,cap,work,wcap=descriptor;require(p_role==C[role] and src+n<=len(state) and dst+cap<=len(state) and work+wcap<=len(state),'pure source data descriptor extent differs')
        sb=bytearray(state[src:src+n]);ob=bytearray(state[dst:dst+cap]);wb=bytearray(state[work:work+wcap]);return sb,ob,wb
    def adopt_data(descriptor,ob,wb):
        _,_,_,dst,cap,work,wcap=descriptor;require(len(ob)==cap and len(wb)==wcap,'actual pure result buffers differ')
        state[dst:dst+cap]=ob;state[work:work+wcap]=wb
    # Full exact previous actual catalog wire enters original setup phase10.
    state[C['PURE_OUTPUT']:C['PURE_OUTPUT']+len(known)]=known
    ret,setup10=advance('mcp_service_setup',10,len(known),1);desc=struct.unpack_from('<7Q',plan,0);require(ret==5 and q(state,0)==11 and desc==(C['P_CANONICAL'],C['PURE_OUTPUT'],len(known),C['PURE_INPUT'],8388608,C['PURE_WORK'],C['W_CANONICAL']),'original setup phase10 canonical descriptor differs')
    sb,ob,wb=pure_data(desc,'P_CANONICAL');require(bytes(sb)==known,'actual catalog wire source handoff altered')
    # Keep original public source limit; a separate private diagnostic is used
    # only if this exact original role has more instructions than that profile.
    value,public=run('mcp_canonical',bytearray(sb),bytearray(ob),bytearray(wb),10000000)
    if value is None:
        print('PUBLIC_10M_CANONICAL_REFUSAL',public['steps'],flush=True)
        value,canon=run('mcp_canonical',sb,ob,wb,250000000)
    else:
        # Never substitute a guessed result: rerun original exact data buffers
        # under the same admitted public source profile to obtain actual bytes.
        value,canon=run('mcp_canonical',sb,ob,wb,10000000)
    if value is None:
        report={'schema':'hepta.audit.current1420-discovery-source-chain.v1','status':'PRIVATE_SOURCE_CANONICAL_BUDGET_REFUSED_NO_DISCOVERY_COMPLETION','source_pins':source_pins,'actual_prior_wire':pin(known),'setup10':setup10,'original_public_canonical_observation':public,'separate_private_canonical_observation':canon,'actual_source_calls':calls,'native_target_executed':False,'production_activated':False};out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True),flush=True);return
    require(0<value<=1048576,'original service canonical result cap refused')
    canonical=bytes(ob[:value]);expected=json.dumps({'tools':expected_tools},ensure_ascii=False,separators=(',',':'),sort_keys=True,allow_nan=False).encode();require(canonical==expected,'actual exact canonical byte projection differs from independent original data oracle')
    adopt_data(desc,ob,wb);del sb,ob,wb;ret,setup11=advance('mcp_service_setup',11,value,1);require(ret==6 and q(state,16)==8 and q(state,0)==0 and q(state,SLOT['catalog_result'])==C['CATALOG_RESULT'] and q(state,SLOT['catalog_result']+8)==len(canonical) and bytes(state[C['CATALOG_RESULT']:C['CATALOG_RESULT']+len(canonical)])==canonical,'original setup phase11 copied catalog source bytes differ')
    print('ACTUAL_CANONICAL_FULL',value,canon['steps'],flush=True)
    def reset_session():
        state[C['SESSION_WORK']:C['SESSION_WORK']+C['W_SESSION']]=bytes(C['W_SESSION']);setq(state,64,C['CACHE']);setq(state,232,0);setq(state,240,0);setq(state,248,0)
    def request(raw):
        # Actual original SDK pure input, then actual stream phase11 role
        # handoff, actual session source, actual stream phase10 when it emits
        # a dispatch descriptor. No write/read/exit/syscall action runs.
        state[C['REQUEST']:C['REQUEST']+len(raw)]=raw;setq(state,200,len(raw));sd=(C['P_SDK'],C['REQUEST'],len(raw),C['PURE_OUTPUT'],160,C['PURE_WORK'],32768);sb,ob,wb=pure_data(sd,'P_SDK');sdk,sdkr=run('mcp_sdk_request',sb,ob,wb);require(sdk==160,'controlled valid SDK input did not yield actual descriptor');adopt_data(sd,ob,wb)
        ret,st11=advance('mcp_service_stream',11,sdk,2);sd2=struct.unpack_from('<7Q',plan,0);require(ret==5 and q(state,0)==10 and sd2==(C['P_SESSION'],C['REQUEST'],len(raw),C['SESSION_OUT'],16777728,C['SESSION_WORK'],C['W_SESSION']),'actual stream session descriptor differs')
        sb,ob,wb=pure_data(sd2,'P_SESSION');ses,sesr=run('mcp_service_session',sb,ob,wb);require(ses is not None,'bounded session source refused observation');adopt_data(sd2,ob,wb)
        r={'payload':pin(raw),'sdk':sdkr,'stream11':st11,'session':sesr,'session_return':ses}
        if ses==session_author.DISPATCH:
            descriptor=bytes(ob[:96]);require(q(descriptor,0)==session_author.DISPATCH_MAGIC and q(descriptor,8)==1,'actual source did not yield tools/list action1');ret,st10=advance('mcp_service_stream',10,ses,2);require(ret==6 and q(state,16)==3 and q(state,0)==0,'original tools/list stream dispatch entry differs');r['stream10']=st10;r['actual_session_descriptor']=pin(descriptor);return r,descriptor,None
        require(0<=ses<=16777728,'source direct session reply extent invalid');reply=bytes(ob[:ses]);r['direct_reply']=pin(reply) if reply else None;return r,None,reply
    def list_reply(raw,modern):
        r,descriptor,reply=request(raw);require(descriptor is not None and reply is None,'tools/list request did not reach original dispatch source');ret,row=advance('mcp_service_dispatch',0,0,3);require(ret==6 and q(state,16)==2 and q(state,0)==19 and q(state,232)==C['SESSION_OUT'] and q(state,248)==0,'original discovery control reply descriptor differs')
        actual=bytes(state[q(state,232):q(state,232)+q(state,240)]);parsed=json.loads(actual);expected_result={'tools':expected_tools+metadata_tools};envelope=json.loads(raw)
        if modern:expected_result.update(cacheScope='public',ttlMs=0,resultType='complete',_meta={'io.modelcontextprotocol/serverInfo':{'name':'hepta-hia','version':'1'}})
        require(parsed=={'jsonrpc':'2.0','id':envelope['id'],'result':expected_result},'actual full typed tools/list projection differs')
        metadata_wire=','.join(json.dumps(x,separators=(',',':')) for x in metadata_tools).encode();result_body=canonical[:-2]+b','+metadata_wire+b']}'
        if modern:result_body=result_body[:-1]+b',"cacheScope":"public","ttlMs":0,"resultType":"complete","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"hepta-hia","version":"1"}}}'
        expected_wire=b'{"jsonrpc":"2.0","id":'+json.dumps(envelope['id'],ensure_ascii=False,separators=(',',':')).encode()+b',"result":'+result_body+b'}\n'
        require(actual==expected_wire,'actual exact tools/list control wire differs')
        r.update(actual_dispatch=row,reply=pin(actual),complete_typed_and_byte_exact=True,actual_hia_tools=12,actual_private_metadata_tools=3,modern=modern,finish_descriptor_only=True)
        return r,descriptor,actual
    reset_session();init,_,init_reply=request(message('initialize',{'protocolVersion':'2025-03-26','capabilities':{},'clientInfo':{'name':'fixture','version':'1'}},1));require(init_reply and json.loads(init_reply)['result']['protocolVersion']=='2025-03-26','actual legacy initialize response differs')
    notification,_,notification_reply=request(message('notifications/initialized',None,None));require(notification_reply==b'','actual initialized notification produced response')
    legacy_raw=message('tools/list',{},'legacy-source-list');legacy,legacy_desc,legacy_reply=list_reply(legacy_raw,False)
    reset_session();modern_raw=message('tools/list',{'_meta':{'io.modelcontextprotocol/protocolVersion':'2026-07-28','io.modelcontextprotocol/clientCapabilities':{'roots':{}}}},'modern-source-list');modern,modern_desc,modern_reply=list_reply(modern_raw,True)
    negatives=[]
    for label,params in (('missing_modern_meta',{}),('unsupported_modern_version',{'_meta':{'io.modelcontextprotocol/protocolVersion':'2032-01-01','io.modelcontextprotocol/clientCapabilities':{'roots':{}}}})):
        reset_session();row,descriptor,reply=request(message('tools/list',params,label));require(descriptor is None and reply and 'error' in json.loads(reply),'actual source rejected request unexpectedly dispatched');row['direct_error']=json.loads(reply)['error'];negatives.append({'case':label,'source_observation':row})
    # Actual source dispatch consumes captured valid session descriptor again
    # with deliberately invalid saved catalog slot extents/descriptor fields.
    for label,extent,bad_idkind in (('short_catalog',len(canonical)-1,False),('catalog_extent_over_1m',1048577,False),('invalid_session_id_kind',len(canonical),True)):
        state[C['REQUEST']:C['REQUEST']+len(modern_raw)]=modern_raw;setq(state,200,len(modern_raw));state[C['SESSION_OUT']:C['SESSION_OUT']+96]=modern_desc;setq(state,SLOT['catalog_result']+8,extent);setq(state,232,0);setq(state,240,0);setq(state,248,0)
        if bad_idkind:setq(state,C['SESSION_OUT']+88,0)
        ret,row=advance('mcp_service_dispatch',0,0,3);require(ret==0 and q(state,232)==0 and q(state,240)==0,'invalid discovery source crossed reply boundary');negatives.append({'case':label,'source_observation':row,'no_reply_descriptor':True})
    setq(state,SLOT['catalog_result']+8,len(canonical));require(bytes(state[C['CATALOG_RESULT']:C['CATALOG_RESULT']+len(canonical)])==canonical,'actual saved catalog bytes changed')
    report={'schema':'hepta.audit.current1420-discovery-source-chain.v1','status':'ACTUAL_SOURCE_DISCOVERY_CHAIN_PASS_UNINSTALLED','exact_runtime':RT,'exact_core':CORE,'author_manifest':pin(manifest_raw),'catalog':pin(raw_catalog),'source_pins':source_pins,'actual_prior_full_catalog_wire':pin(known),'actual_canonical_wire':pin(canonical),'actual_canonical_exact_byte_oracle':True,'setup_phase10':setup10,'original_public_canonical_observation':public,'actual_canonical_observation':canon,'setup_phase11':setup11,'actual_initialized_source_reply':init,'actual_initialized_notification':notification,'legacy_actual_tools_list':legacy,'modern_actual_tools_list':modern,'actual_negative_cases':negatives,'metadata_tools':metadata_tools,'actual_source_calls':calls,'original_service_state_bytes':C['STATE_BYTES'],'original_public_source_budget':10000000,'private_source_diagnostic_budget':250000000,'actual_child_or_service_started':False,'native_target_executed':False,'owner_execution':False,'transport_executed':False,'production_activated':False,'ordinary_native_service_qualification':False}
    out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');out.with_suffix('.canonical.json').write_bytes(canonical);out.with_suffix('.legacy.json').write_bytes(legacy_reply);out.with_suffix('.modern.json').write_bytes(modern_reply);print(json.dumps({'status':report['status'],'calls':calls,'canonical':report['actual_canonical_wire'],'canonical_steps':canon['steps'],'legacy':legacy['reply'],'modern':modern['reply'],'negative_cases':len(negatives),'actual_hia_tools':12,'actual_private_metadata_tools':3},sort_keys=True),flush=True);_require_source_scope();require(not git(rt,'status','--short') and not git(core,'status','--short'),'source changed')

if __name__=='__main__':main()
