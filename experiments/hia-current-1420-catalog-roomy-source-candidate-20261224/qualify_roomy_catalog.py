#!/usr/bin/env python3
"""Actual original/candidate source controls; separate private full diagnostic."""
import argparse,ast,copy,gzip,hashlib,json,struct,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from author_roomy_catalog import RT,CORE,pin,require,git,exact,derive,get_pseudo
BASE='d4b3e90d559e5d422cf588cabe9f76218a775d00'
PREFIX='experiments/hia-current-1420-full-catalog-wire-source-reference-20261224/'
def q(w,off):return struct.unpack_from('<Q',w,off)[0]
def setq(w,off,v):struct.pack_into('<Q',w,off,v)
def fresh(payload,cap,work):return [bytearray(payload),bytearray(b'\xa5'*cap),bytearray(b'\xa5'*work)]

def main():
    p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path,required=True);p.add_argument('--hepta',type=Path,required=True);p.add_argument('--candidate',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--mode',choices=('small','full'),required=True);a=p.parse_args()
    rt,core,candidate,out=a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.candidate.resolve(strict=True),a.output.absolute();require(out.parent.resolve(strict=True)==out.parent and not out.exists() and not out.is_relative_to(rt) and not out.is_relative_to(core),'fresh output outside sources required');require(git(rt,'rev-parse','HEAD').decode().strip()==RT and git(core,'rev-parse','HEAD').decode().strip()==CORE,'exact source pair required');require(not git(rt,'status','--short') and not git(core,'status','--short'),'clean pinned sources required')
    sys.path.insert(0,str(core));from tools import generate_hia_mcp_catalog as author
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View,HIAProgramBudgetExceeded
    from hepta.hia_program import HIAProgramRejected
    from tools.check_hia_agent_schema_sources import _require_source_scope
    _require_source_scope();old_raw=exact(core,author.SOURCE,CORE);new_raw,relation,pseudo,original=derive(author,old_raw);require(new_raw==(candidate/'mcp_catalog_wire_roomy_v1.hepta').read_bytes() and relation==json.loads((candidate/'SOURCE_RELATION.json').read_bytes()),'exact candidate author replay differs')
    models={'old':assemble_program(old_raw),'new':assemble_program(new_raw)};ids={f.name:'f'+str(i) for i,f in enumerate(ast.parse(pseudo).body)}
    watched={ids[x]:x for x in ('catalog','decode_json','preflight','compact','entry_valid','emit_title','roomy_bound')};actual_calls=0
    def run(which,fn,args,raw_roots,limit=10000000):
        nonlocal actual_calls
        _require_source_scope();actual_calls+=1;metrics={k:{'calls':0,'inclusive_steps':0,'completed':0} for k in watched.values()};roomy=[]
        class Observed(_Machine):
            def invoke(self,function,args,depth=0):
                key=watched.get(function['name'])
                if key is None:return super().invoke(function,args,depth)
                row=metrics[key];row['calls']+=1;start=self.steps
                try:
                    vals=super().invoke(function,args,depth);row['completed']+=1
                    if key=='roomy_bound':roomy.append(bool(vals[0]))
                    return vals
                finally:row['inclusive_steps']+=self.steps-start
        roots=[_Owner(-i-1,raw) for i,raw in enumerate(raw_roots)];views=[_View(roots[x[0]],x[1]) if isinstance(x,tuple) else x for x in args]
        heap_limit=(64 if limit>10000000 else 128)<<20
        vm=Observed(models[which],limit,heap_limit,None,256);started=time.monotonic()
        try:values=vm.invoke(vm.functions[fn],views)
        except HIAProgramBudgetExceeded as err:return None,{'status':'PRIVATE_SOURCE_BUDGET_REFUSAL','reason':str(err),'steps':vm.steps,'profile_limit':limit,'metrics':metrics,'raw_resources':vm.resources(),'roomy_results':roomy}
        require(all(x.active for x in views if isinstance(x,_View)),'borrow expired in source observation')
        try:
            ledger=vm.report(fn,'returned',values,external_roots=tuple(roots));formal=True;formal_reason=None
            require(limit<=10000000,'over-limit formal evaluator unexpectedly qualified')
        except HIAProgramRejected as err:
            require(limit>10000000 and 'invalid explicit evaluator limits' in str(err),'unexpected evaluator refusal');formal=False;formal_reason=str(err)
        return values[0],{'status':'SOURCE_RETURNED','returned':values[0],'steps':vm.steps,'profile_limit':limit,'metrics':metrics,'roomy_results':roomy,'raw_resources':vm.resources(),'formal_observation_admitted':formal,'formal_observation_refusal':formal_reason,'elapsed_seconds':time.monotonic()-started}
    def invoke_entry(which,payload,cap,work,limit=10000000):
        raws=fresh(payload,cap,work);r,receipt=run(which,'f0',[(0,False),(1,True),(2,True)],raws,limit);require(bytes(raws[0])==payload,'input source mutated');return r,receipt,raws
    if a.mode=='full':
        raw=exact(core,'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',CORE);require(raw==exact(rt,'src/mcp/hia_tool_catalog.json',RT),'exact current catalog pair differs');old_report=json.loads(git(rt,'show',BASE+':'+PREFIX+'EXPLICIT_FULL_SOURCE_ACTUAL.json'));old_wire=gzip.decompress(git(rt,'show',BASE+':'+PREFIX+'EXPLICIT_FULL_SOURCE_ACTUAL.wire.json.gz'));require(pin(old_wire)==old_report['projected'] and old_report['catalog']==pin(raw) and old_report['source']==relation['old_source'],'exact remote baseline actual evidence differs')
        ret,receipt,raws=invoke_entry('new',raw,8389120,33554432,250000000);report={'schema':'hepta.audit.current1420-roomy-catalog-full-private-source-pair.v1','source_relation':relation,'actual_original_baseline':old_report,'actual_candidate':receipt,'actual_candidate_calls':actual_calls,'old_native_runner_changed':False,'original_public_evaluator_limit_changed':False,'native_target_executed':False,'production_activated':False}
        if ret is not None and 0<ret<=len(raws[1]):
            result=bytes(raws[1][:ret]);require(result==old_wire,'complete actual candidate projection differs from published original actual bytes');require(receipt['roomy_results']==[True] and receipt['metrics']['compact']['calls']==12,'roomy original no-write pass not skipped exactly')
            require(receipt['formal_observation_admitted'] is False,'private high-budget formal receipt must remain refused');report.update(status='PRIVATE_SOURCE_EXACT_WIRE_PAIR_PASS_UNSELECTED',actual_candidate_wire=pin(result),actual_original_wire=pin(old_wire),complete_actual_wire_exact=True,actual_instruction_steps_saved=old_report['actual_steps']-receipt['steps'],full_source_formal_receipt_not_admitted=True);(out.with_suffix('.wire.json')).write_bytes(result)
        else:report.update(status='PRIVATE_SOURCE_CANDIDATE_REFUSAL_UNSELECTED',complete_actual_wire_exact=False)
        out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in report.items() if k not in ('source_relation','actual_original_baseline')},sort_keys=True),flush=True)
        require(report['complete_actual_wire_exact'],'actual full private candidate did not complete');return
    from tests.test_hia_mcp_catalog_native import example
    make=lambda d,pretty=False,ascii=True:json.dumps(d,ensure_ascii=ascii,indent=2 if pretty else None,separators=None if pretty else (',',':')).encode()
    base=example();good=make(base,pretty=True);cases=[('stock_escaped_pretty',good),('stock_utf8_compact',make(base,ascii=False))]
    v=copy.deepcopy(base);v['tools'][3]['inputSchema'].update({'nested':['quote \" \\ \n',None,False,12.5,{'escape':'\r\t🔥'}]});v['tools'][8]['description']='\u0000\u2028\\\"';cases.append(('nested_null_escaped_numbers',make(v,pretty=True)))
    v=copy.deepcopy(base);v['tools'][0]['description']=' x \\ \" \t ' * 350;cases.append(('long_escaped_description',make(v)))
    cases.append(('duplicate_schema_key',make(base).replace(b'"schema":',b'"schema":"x","schema":',1)))
    for label in ('wrong_profile','short_tool_list','reordered','wrong_field','extra_field','null_schema','wrong_tool_name'):
        v=copy.deepcopy(base);ts=v['tools']
        if label=='wrong_profile':v['schema']='unowned'
        elif label=='short_tool_list':ts.pop()
        elif label=='reordered':ts[0],ts[1]=ts[1],ts[0]
        elif label=='wrong_field':ts[-1]['annotations']=False
        elif label=='extra_field':ts[-1]['title']='not derived'
        elif label=='null_schema':ts[-1]['inputSchema']=None
        else:ts[-1]['name']='not-hia-slot'
        cases.append((label,make(v)))
    cases.extend((('truncated_json',good[:-1]),('invalid_escape',make(base).replace(b'quote',b'\\q',1)),('invalid_utf8',make(base).replace(b'quote',b'\xff',1)),('empty_input',b'')))
    rows=[];valid_state=None
    def pair(label,payload,cap=1<<20,work=1<<20):
        x,xr,xs=invoke_entry('old',payload,cap,work);y,yr,ys=invoke_entry('new',payload,cap,work);require(x is not None and y is not None and xr['formal_observation_admitted'] and yr['formal_observation_admitted'],'bounded small source pair did not return under original public budget')
        require(x==y and all(a==b for a,b in zip(xs,ys)),'old/new complete mutable bytes differ '+label)
        row={'case':label,'payload':pin(payload),'capacity':cap,'workspace':work,'returned_u32':x,'old':xr,'new':yr,'exact_complete_input_output_workspace_bytes_equal':True,'output':pin(xs[1]),'workspace_bytes':pin(xs[2])}
        if 0<x<=cap:require(json.loads(bytes(xs[1][:x]))['tools']==[{'title':t['name'].replace('_',' ').upper(),**t} for t in json.loads(payload)['tools']],'old actual complete typed projection differs');row['actual_wire']=pin(xs[1][:x]);require(yr['roomy_results']==[True] and yr['metrics']['compact']['calls']==12,'valid roomy fixture did not take exact candidate lane')
        rows.append(row);return xs,x,y
    for label,payload in cases:
        xs,x,y=pair(label,payload)
        if label=='stock_escaped_pretty':valid_state=xs
    for cap,work in ((8191,1<<20),(8192,1<<20),(1<<20,127),(1<<20,128),(0,0)):
        pair('tight_or_preflight_refusal_'+str(cap)+'_'+str(work),good,cap,work)
    require(valid_state is not None,'actual original decoded arena unavailable')
    # Actual decoder-created row spans, never synthesized. Read original
    # lookup function for array field and each name; exact small returned arena.
    w=valid_state[2];r,lookup_rec=run('old',ids['lookup'],[(0,True),64,2],[w]);require(r!=2**64-1,'original tools lookup refused');offset=q(w,r+24);first=offset;bound=13;spans=[]
    for ordinal in range(1,13):
        row=64+offset*72;body=q(w,row+56);extent=q(w,row+64);name,nrec=run('old',ids['lookup'],[(0,True),row,3],[w]);width=q(w,name+32);bound+=extent-1+10+width+2+int(ordinal>1);spans.append((row,body,extent));offset=q(w,row+16)
    guards=[]
    def bound_case(label,cap,mutate=None,expected=False):
        arena=bytearray(w);source=bytearray(good);output=bytearray(b'\xa5'*cap)
        if mutate:mutate(arena)
        before=[bytes(x) for x in (source,output,arena)];result,rec=run('new',ids['roomy_bound'],[(0,False),(1,True),(2,True),first],[source,output,arena]);require(bool(result)==expected and all(bytes(x)==b for x,b in zip((source,output,arena),before)),'roomy precheck guard changed source/arena/output '+label)
        guards.append({'case':label,'capacity':cap,'expected':expected,'actual':rec,'complete_no_write':True})
    bound_case('actual_decoded_span_bound_exact',bound,expected=True);bound_case('actual_decoded_span_bound_minus_one',bound-1);bound_case('zero_capacity',0)
    row0,body0,extent0=spans[0];row1,body1,extent1=spans[1]
    for label,edit in (('past_source',lambda w:setq(w,row0+56,len(good))),('zero_extent',lambda w:setq(w,row0+64,0)),('extent_past_source',lambda w:setq(w,row0+64,len(good)+1)),('max_u64_extent',lambda w:setq(w,row0+64,(1<<64)-1)),('overlap',lambda w:setq(w,row1+56,body0)),('shape_invalid',lambda w:setq(w,row0,0))):bound_case(label,1<<20,edit)
    # Direct original count-mode function on in-bounds lexical data, including
    # malformed quote/escape strings. It only counts, never admits JSON.
    compact=[]
    for i,lex in enumerate((b'',b' x \t\r\n ',b'"quote\\\""',b'"unterminated',b'"escape\\',b'{"null":null}',b'\xf0\x9f\x94\x92',b'"\\uD800"',b'\x00\xff')):
        s=bytearray(lex);o=bytearray(b'\xa5'*64);before=(bytes(s),bytes(o));r,rec=run('old',ids['compact'],[(0,False),(1,True),13,0,len(s),False],[s,o]);require(13<=r<=13+len(s) and (bytes(s),bytes(o))==before,'skipped compact count range/no-write proof failed');compact.append({'case':i,'source':pin(lex),'actual':rec,'bounded_no_write':True})
    report={'schema':'hepta.audit.current1420-roomy-catalog-bounded-source-controls.v1','status':'ACTUAL_BOUNDED_PAIRED_SOURCE_PASS_UNSELECTED','source_relation':relation,'actual_source_vm_calls':actual_calls,'actual_old_new_full_buffer_pairs':len(rows),'actual_readonly_bound_guards':len(guards),'actual_old_compact_no_write_controls':len(compact),'raw_decoded_upper_bound':bound,'actual_original_source_cases':rows,'direct_helper_guards':guards,'original_compact_count_cases':compact,'source_native_runner_changed':False,'native_target_executed':False,'production_activated':False}
    out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in report.items() if k not in ('source_relation','actual_original_source_cases','direct_helper_guards','original_compact_count_cases')},sort_keys=True),flush=True)
    _require_source_scope();require(not git(rt,'status','--short') and not git(core,'status','--short'),'source changed')
if __name__=='__main__':main()
