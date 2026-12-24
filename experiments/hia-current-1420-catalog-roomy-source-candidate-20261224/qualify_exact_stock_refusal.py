#!/usr/bin/env python3
"""Exact full current catalog, unchanged ordinary 1MiB capacity refusal."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from author_roomy_catalog import RT,CORE,pin,git,exact,require,derive

def main():
    p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path,required=True);p.add_argument('--hepta',type=Path,required=True);p.add_argument('--candidate',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();rt,core,cand,out=a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.candidate.resolve(strict=True),a.output.absolute();require(out.parent.resolve(strict=True)==out.parent and not out.exists() and not out.is_relative_to(rt) and not out.is_relative_to(core),'fresh output required');require(git(rt,'rev-parse','HEAD').decode().strip()==RT and git(core,'rev-parse','HEAD').decode().strip()==CORE,'exact source pair required');require(not git(rt,'status','--short') and not git(core,'status','--short'),'clean source required');sys.path.insert(0,str(core))
    from tools import generate_hia_mcp_catalog as author
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View
    from tools.check_hia_agent_schema_sources import _require_source_scope
    _require_source_scope();old=exact(core,author.SOURCE,CORE);new,rel,_,_=derive(author,old);require(new==(cand/'mcp_catalog_wire_roomy_v1.hepta').read_bytes() and rel==json.loads((cand/'SOURCE_RELATION.json').read_bytes()),'candidate source replay differs');raw=exact(core,'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',CORE);require(raw==exact(rt,'src/mcp/hia_tool_catalog.json',RT),'catalog pair differs')
    rows={};prior=None
    for name,data in (('old',old),('candidate',new)):
        program=assemble_program(data);bufs=[bytearray(raw),bytearray(b'\xa5'*(1<<20)),bytearray(b'\xa5'*(1<<20))];roots=[_Owner(-i-1,r) for i,r in enumerate(bufs)];m=_Machine(program,10000000,64<<20,None,256);values=m.invoke(m.functions['f0'],[_View(roots[0],False),_View(roots[1],True),_View(roots[2],True)]);ledger=m.report('f0','returned',values,external_roots=tuple(roots));require(values[0]==4294967293 and m.steps==809,'ordinary stock cap refusal differs');require(bytes(bufs[0])==raw,'source changed');current=tuple(bytes(b) for b in bufs)
        if prior is None:prior=current
        else:require(prior==current,'exact full current stock refusal buffer differs')
        rows[name]={'source':pin(data),'return_u32':values[0],'steps':m.steps,'actual_public_bound_resource_observation':ledger['resources'],'actual_source_input':pin(bufs[0]),'actual_output':pin(bufs[1]),'actual_workspace':pin(bufs[2])}
    report={'schema':'hepta.audit.current1420-roomy-exact-current-stock-refusal.v1','status':'ACTUAL_IDENTICAL_STOCK_1M_SOURCE_REFUSAL','actual_source_calls':2,'actual_public_source_budget':10000000,'original_ordinary_capacity':1<<20,'original_ordinary_workspace':1<<20,'complete_all_buffer_bytes_equal':True,'catalog':pin(raw),'results':rows,'native_target_executed':False,'production_activated':False};out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True),flush=True);_require_source_scope()
if __name__=='__main__':main()
