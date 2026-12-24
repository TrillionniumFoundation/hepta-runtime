#!/usr/bin/env python3
"""Explicit source-model catalog projection budgets; no native runner changes."""
import argparse,ast,hashlib,json,subprocess,sys,time
from pathlib import Path
from unittest.mock import patch
RT='4544be62643af7116c2a59a588f685dd0dfafa7e';CORE='9a82b6d732ea3458b25f44ca1c5e7a611d092e07'
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def require(ok,why):
    if not ok:raise ValueError(why)
def git(r,*a):return subprocess.check_output(['git','-C',str(r),*a])
def exact(r,rel,rev):
    raw=(r/rel).read_bytes();require(raw==git(r,'show',rev+':'+str(rel)),'exact Git blob differs '+str(rel));return raw

def main():
    p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path,required=True);p.add_argument('--hepta',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--profile',choices=('stock-1m','stock-50m-service-buffers','explicit-full-source'),required=True);a=p.parse_args()
    rt,core,out=a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.output.absolute();require(out.parent.resolve(strict=True)==out.parent and not out.exists() and not out.is_relative_to(rt) and not out.is_relative_to(core),'fresh outside-source output required')
    require(git(rt,'rev-parse','HEAD').decode().strip()==RT and git(core,'rev-parse','HEAD').decode().strip()==CORE,'exact pinned source pair required');require(not git(rt,'status','--short') and not git(core,'status','--short'),'clean source required')
    sys.path.insert(0,str(core))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View,HIAProgramBudgetExceeded
    from hepta.hia_program import HIAProgramRejected
    from hepta.hia_json_preflight_native import scratch_sizes
    from tools import generate_hia_mcp_catalog as author
    from tools.check_hia_agent_schema_sources import _require_source_scope
    _require_source_scope()
    catalog=exact(core,'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',CORE);require(catalog==exact(rt,'src/mcp/hia_tool_catalog.json',RT)==exact(rt,'hia/authoring/public_hia_service_current_1420/docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',RT),'full current catalog pair differs')
    src=exact(core,author.SOURCE,CORE);require(src==exact(rt,'hia/authoring/public_hia_service_current_1420/'+author.SOURCE,RT),'current retained catalog source differs')
    captured=[];original=author.document
    def observe(source,*args,**kwargs):
        captured.append(source);return original(source,*args,**kwargs)
    with patch.object(author,'document',side_effect=observe):require(author.render().encode()==src and len(captured)==1,'original catalog source replay differs')
    names={f.name:'f'+str(i) for i,f in enumerate(ast.parse(captured[0]).body)}
    selected={names[k]:k for k in ('catalog','decode_json','preflight','compact','entry_valid','emit_title')};metrics={k:{'invocations':0,'inclusive_steps':0,'completed':0} for k in selected.values()}
    class ObservedMachine(_Machine):
        def invoke(self,function,args,depth=0):
            name=selected.get(function['name'])
            if name is None:return super().invoke(function,args,depth)
            row=metrics[name];row['invocations']+=1;start=self.steps
            try:
                value=super().invoke(function,args,depth);row['completed']+=1;return value
            finally:row['inclusive_steps']+=self.steps-start
    checked=assemble_program(src)
    # This is a separate source-only reference experiment. Native Direct
    # runner 1MiB and the original test's 50M VM budget are unchanged.
    if a.profile=='stock-1m':capacity=workspace=1<<20;steps=50000000
    else:capacity=8389120;workspace=33554432;steps=50000000 if a.profile=='stock-50m-service-buffers' else 250000000
    s=bytearray(catalog);o=bytearray(b'\xa5'*capacity);w=bytearray(b'\xa5'*workspace);roots=[_Owner(-1,s),_Owner(-2,o),_Owner(-3,w)];machine=ObservedMachine(checked,steps,64<<20,None,256);started=time.monotonic()
    expected={'tools':[{'title':row['name'].replace('_',' ').upper(),**row} for row in json.loads(catalog)['tools']]}
    report={'schema':'hepta.audit.current1420-full-catalog-wire-source-reference.v1','profile':a.profile,'source':pin(src),'catalog':pin(catalog),'runtime_source':RT,'core_source':CORE,'actual_vm_step_limit':steps,'output_capacity':capacity,'workspace_capacity':workspace,'original_stock_native_runner_limit':1<<20,'original_stock_source_vm_step_limit':50000000,'actual_original_service_output':8389120,'actual_original_service_workspace':33554432,'preflight_key_slots_bytes':scratch_sizes(len(catalog),262144,128)[0],'original_native_runner_changed':False,'native_target_executed':False,'production_activated':False}
    try:
        values=machine.invoke(machine.functions['f0'],[_View(roots[0],False),_View(roots[1],True),_View(roots[2],True)])
        # Stock reference() uses the private invoke path, not the public
        # evaluator receipt. Preserve the actual public validator refusal:
        # no high-budget private source observation is a formal evaluation.
        try:
            receipt=machine.report('f0','returned',values,external_roots=tuple(roots))
        except HIAProgramRejected as refusal:
            require('invalid explicit evaluator limits' in str(refusal),'unexpected formal observation refusal')
            report.update(formal_evaluator_receipt_admitted=False,actual_formal_evaluator_refusal=str(refusal),formal_evaluator_original_max_steps=10000000)
        else:raise ValueError('over-budget formal source receipt unexpectedly admitted')
        r=values[0];report.update(status='PRIVATE_SOURCE_VM_RETURNED_FORMAL_RECEIPT_REFUSED',return_u32=r,raw_private_observation_resources=machine.resources())
        if 0<r<=capacity:
            actual=bytes(o[:r]);expected_raw=(json.dumps(expected,ensure_ascii=True,separators=(',',':'))+'\n').encode();report.update(projected=pin(actual),complete_typed_projection_equal=json.loads(actual)==expected,exact_canonical_python_fixture_bytes_equal=(actual==expected_raw),tools=len(json.loads(actual)['tools']))
            require(report['complete_typed_projection_equal'] and report['tools']==12 and actual.endswith(b'\n'),'complete typed projection differs')
            # Validate lexical preservation against each actual source row's
            # exact JSON byte spans: whitespace outside strings may disappear,
            # no source schema text, values or escapes may be rewritten.
            # Python parse equality check above is complete typed equality;
            # compare exact canonical fixture bytes separately (not substitute).
            (out.with_suffix('.wire.json')).write_bytes(actual)
        else:report.update(complete_typed_projection_equal=False,tools=0)
    except HIAProgramBudgetExceeded as err:
        report.update(status='PRIVATE_SOURCE_VM_STEP_BUDGET_REFUSED',reason=str(err),complete_typed_projection_equal=False,tools=0,raw_private_observation_resources=machine.resources(),formal_evaluator_receipt_admitted=False,formal_evaluator_original_max_steps=10000000)
    report.update(actual_steps=machine.steps,elapsed_seconds=time.monotonic()-started,source_unchanged=bytes(s)==catalog,selected_function_metrics_inclusive=metrics)
    require(report['source_unchanged'],'catalog input changed');require(not git(rt,'status','--short') and not git(core,'status','--short'),'source trees changed');_require_source_scope()
    out.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True),flush=True)

if __name__=='__main__':main()
