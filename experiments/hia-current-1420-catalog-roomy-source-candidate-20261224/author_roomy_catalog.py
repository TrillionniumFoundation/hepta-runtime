#!/usr/bin/env python3
"""Explicit candidate: conservative read-only roomy precheck, exact fallback."""
import argparse,ast,hashlib,json,subprocess,sys
from pathlib import Path
from unittest.mock import patch
RT='4544be62643af7116c2a59a588f685dd0dfafa7e';CORE='9a82b6d732ea3458b25f44ca1c5e7a611d092e07'
HELPER=r'''
def roomy_bound(s:readbuf, o:mutbuf, w:mutbuf, offset:u64) -> bool:
    remaining = length(o)
    if remaining < 13:
        return False
    remaining = remaining - 13
    ordinal = 1
    previous_end = 0
    while ordinal <= 12:
        row = 64 + offset * 72
        if entry_valid(w, row, ordinal) == 0:
            return False
        body = get(w, row + 56)
        extent = get(w, row + 64)
        if body < previous_end or body >= length(s) or extent == 0 or extent > length(s) - body:
            return False
        name = lookup(w, row, 3)
        width = get(w, name + 32)
        if width > 192:
            return False
        overhead = 10 + width + 2
        if ordinal > 1:
            overhead = overhead + 1
        if overhead > remaining:
            return False
        remaining = remaining - overhead
        if extent - 1 > remaining:
            return False
        remaining = remaining - (extent - 1)
        previous_end = body + extent
        offset = get(w, row + 16)
        ordinal = ordinal + 1
    return True
'''

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def require(ok,why):
    if not ok:raise ValueError(why)
def git(r,*a):return subprocess.check_output(['git','-C',str(r),*a])
def exact(r,rel,rev):
    raw=(r/rel).read_bytes();require(raw==git(r,'show',rev+':'+str(rel)),'exact Git blob differs '+str(rel));return raw

def get_pseudo(author):
    captured=[];original=author.document
    def observe(source,*args,**kwargs):captured.append(source);return original(source,*args,**kwargs)
    with patch.object(author,'document',side_effect=observe):rendered=author.render().encode()
    require(len(captured)==1,'exact original author source capture differs');return captured[0],rendered

def derive(author,old_raw):
    from hepta.hia_agent_assembly import render_assembly,assemble_program
    source,rendered=get_pseudo(author);require(rendered==old_raw,'complete original author replay differs')
    # Constants are exact original author values, not profile changes.
    require(len(author.PREFIX)==10 and len(author.TITLE)==10 and len(author.tool_names())==12,'catalog constant domain differs')
    start='    offset = get(w, tools + 24)\n    total = 10 + 3\n';end='    prefix(o)\n'
    require(source.count(start)==1 and source.count(end)==1,'original first-pass anchors differ')
    before=source.index(start);after=source.index(end,before);block=source[before:after]
    require(block.startswith(start) and block.endswith('        return 4294967293\n') and block.count('entry_valid(w, row, ordinal)')==1 and block.count('compact(s, o, total, body + 1, end, False)')==1,'original exact first pass changed')
    indent='    if roomy_bound(s, o, w, get(w, tools + 24)) == False:\n'+''.join('    '+line if line.strip() else line for line in block.splitlines(keepends=True))
    changed=source[:before]+indent+source[after:]+HELPER
    require(changed.endswith(HELPER) and changed.count(indent)==1 and changed[:-len(HELPER)].replace(indent,block,1)==source,'pseudo inverse is not exact')
    # Mechanical read-only call closure and skipped compact shape. Built-ins
    # are the original scalar length/byte/choose; any unknown or writing call
    # refuses the candidate rather than silently assuming purity.
    nodes={f.name:f for f in ast.parse(changed).body}
    readonly=set();pending=['roomy_bound','entry_valid'];builtins={'length','byte','choose','widen'}
    while pending:
        name=pending.pop()
        if name in readonly:continue
        require(name in nodes,'unknown call in precheck closure '+name);readonly.add(name)
        for call in [n for n in ast.walk(nodes[name]) if isinstance(n,ast.Call)]:
            require(isinstance(call.func,ast.Name),'unexpected indirect precheck call');target=call.func.id
            require(target in nodes or target in builtins,'unadmitted precheck call '+target)
            if target in nodes:pending.append(target)
    require(not readonly.intersection({'store','put','copy','compact','decode_json','prefix','emit_title'}),'precheck call closure contains write owner')
    comp=nodes['compact'];calls=[n.func.id for n in ast.walk(comp) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name)]
    require(sorted(calls)==['byte','store'],'unexpected original compact calls')
    parents={id(child):parent for parent in ast.walk(comp) for child in ast.iter_child_nodes(parent)}
    store=next(n for n in ast.walk(comp) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='store');node=store
    guarded=False
    while id(node) in parents:
        parent=parents[id(node)]
        if isinstance(parent,ast.If) and isinstance(parent.test,ast.Name) and parent.test.id=='emit' and node in parent.body:guarded=True
        node=parent
    require(guarded,'original store not under exact emit guard')
    require(len([n for n in ast.walk(comp) if isinstance(n,ast.Return)])==1 and isinstance(comp.body[-1],ast.Return) and ast.unparse(comp.body[-1].value)=='target','original count has unexpected refusal')
    candidate=render_assembly(author.document(changed,'mcp_catalog_wire')).encode()
    old=assemble_program(old_raw).as_dict();new=assemble_program(candidate).as_dict()
    a={f['name']:f for f in old['functions']};b={f['name']:f for f in new['functions']}
    delta=[k for k in a if a[k]!=b[k]];added=sorted(set(b)-set(a));require(delta==['f0'] and added==['f'+str(len(a))] and len(b)==len(a)+1,'unreviewed complete Core body change')
    restored=dict(new);restored['functions']=[a['f0'] if f['name']=='f0' else f for f in new['functions'] if f['name'] not in added];require(restored==old,'complete original Core inverse differs')
    relation={'schema':'hepta.audit.current1420-catalog-roomy-source-candidate.v1','old_source':pin(old_raw),'candidate_source':pin(candidate),'old_pseudo':pin(source.encode()),'candidate_pseudo':pin(changed.encode()),'original_first_pass_exact_inverse':True,'all_original_function_bodies_except_f0_retained_exact':True,'complete_core_inverse_exact':True,'changed':['f0'],'added':added,'read_only_call_closure':sorted(readonly),'original_compact_calls':calls,'original_compact_store_only_under_emit_true':guarded,'original_compact_unique_return_target':True,'bounded_source_arithmetic':{'source_maximum_original':8388608,'raw_extent_guard':'1 <= extent <= len(s) - body; strictly nonoverlap; body < len(s)','title_width_guard':192,'capacity_subtraction_guard':'subtract only after amount <= remaining; no capacity sum overflow','no_write_count_bound':'increment target at most extent-1 times; source access body+1 .. body+extent-1 is in bounds; emit=False never calls store'},'functions':len(b),'blocks':sum(len(f['blocks']) for f in b.values()),'ops':sum(len(x['ops']) for f in b.values() for x in f['blocks']),'production_activated':False,'original_limits_changed':False}
    return candidate,relation,changed,source

def main():
    p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path,required=True);p.add_argument('--hepta',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();rt,core,out=a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.output.absolute();require(out.parent.resolve(strict=True)==out.parent and not out.exists() and not out.is_relative_to(rt) and not out.is_relative_to(core),'fresh output outside sources required');require(git(rt,'rev-parse','HEAD').decode().strip()==RT and git(core,'rev-parse','HEAD').decode().strip()==CORE,'exact source pins required');require(not git(rt,'status','--short') and not git(core,'status','--short'),'clean source required')
    sys.path.insert(0,str(core));from tools import generate_hia_mcp_catalog as author
    from tools.check_hia_agent_schema_sources import _require_source_scope
    _require_source_scope();old=exact(core,author.SOURCE,CORE);require(old==exact(rt,'hia/authoring/public_hia_service_current_1420/'+author.SOURCE,RT),'retained original catalog source differs');candidate,relation,_,_=derive(author,old)
    out.mkdir(mode=0o700);(out/'mcp_catalog_wire_roomy_v1.hepta').write_bytes(candidate);(out/'SOURCE_RELATION.json').write_text(json.dumps(relation,indent=2,sort_keys=True)+'\n');print(json.dumps(relation,sort_keys=True),flush=True);_require_source_scope();require(not git(rt,'status','--short') and not git(core,'status','--short'),'source changed')
if __name__=='__main__':main()
