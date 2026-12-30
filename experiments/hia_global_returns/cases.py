# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit alternative bodies for nine existing call graphs plus one branch fixture."""
import ast
from collections import Counter
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from graph import setup,select_for,equivalent,need,digest


def expression(symbol,params,body):
    return f"""hia-asm.v2 hepta.hia.program.v9 proposed
exports({symbol})
fn {symbol}({params}) -> (u32) effects() entry(start)
block start(*)
{body}
  ret(answer)
end
"""


def translation(name,offset,narrow):
    symbol="lift_"+name if narrow else name
    op="add" if offset>0 else "sub"
    result="tmp" if narrow else "answer"
    body=f"  k:u32 = const {abs(offset)}\n  {result}:u32 = int.{op}.wrap(x,k)"
    mask=""
    if narrow:
        body+="\n  byte:u32 = const 255\n  answer:u32 = bit.and(tmp,byte)"
        mask="lit r7 000000ff\nand r0 r7\n"
    plan=(f"HIAREG01 1 {symbol}\nmov r0 r1\nlit r7 {abs(offset):08x}\n{op} r0 r7\n"+mask+"ret\n")
    return expression(symbol,"x:u32",body),[plan]


def cases(h,rt):
    folder=h/"examples/hia_safe_core"
    paths=(("scalar_calls_depth4","fn0",-3,True),("scalar_calls_repeated","entry",2,False),
           ("source_calls_depth4_u32","fn0",-3,False),("source_calls_depth4_u8","fn0",-3,True),
           ("source_calls_repeated_u32","entry",2,False),("source_calls_repeated_u8","entry",2,True))
    for p,name,k,mask in paths:
        data=(folder/(p+".core.hepta")).read_bytes()
        yield p,data,*translation(name,k,mask)
    for p,name,k in (("source_static_calls_depth4_u8","fn0",254),
                     ("source_static_calls_repeated_u8","entry",255)):
        data=(folder/(p+".core.hepta")).read_bytes()
        yield p,data,expression("lift_"+name,"",f"  answer:u32 = const {k}"),[]
    data=(rt/"experiments/hia_agent_edits/calls.hepta").read_bytes()
    yield "calls",data,*translation("work",1,True)
    tree=ast.parse((h/"tests/test_hia_machine_source_map.py").read_text())
    data,=[n.value.value.encode() for n in tree.body if isinstance(n,ast.Assign) and
           len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="FLOW"]
    flow=expression("lift_choose","x:u32,flag:u32","""  one:u32 = const 1
  low:u32 = bit.and(flag,one)
  yes:bool = compare.eq(low,one)
  inc:u32 = int.add.wrap(x,one)
  twice:u32 = int.add.wrap(inc,inc)
  answer:u32 = select(yes,inc,twice)""")
    plan="""HIAREG01 2 lift_choose
lit r7 00000001
add r1 r7
and r2 r7
mov r0 r1
add r0 r1
cmp r2 r7
ceq r0 r1
ret
"""
    yield "branch",data,flow,[plan]


def test(h,rt,six,home):
    out=[]
    counts=Counter()
    with setup(h,six,home) as c:
        for p,original,flow,plans in cases(h,rt):
            print(p,file=sys.stderr,flush=True)
            meta,valid=equivalent(original,flow.encode())
            need(valid is not None,meta)
            lines=flow.splitlines()
            for i,line in enumerate(lines):
                if " = const " in line:
                    left,value=line.rsplit(" ",1)
                    lines[i]=left+" "+str(int(value)^1)
                    break
            bad,invalid=equivalent(original,("\n".join(lines)+"\n").encode())
            need(invalid is None and bad["observed"]!=bad["expected"],"negative case")
            results=[]
            for target in c.description["verify_proposal"]["targets"]:
                report,obj=select_for(c,original,flow.encode(),target,plans,1)
                need(obj and report["selected_sha256"]==digest(obj),p)
                if plans:
                    note=report["selection"]["attempts"][0]
                    need(note["proof"]=="live_u32_return",(p,target,note))
                counts[report["decision"]]+=1
                results.append({k:report[k] for k in ("target","flow_paths","flow_sha256","flow_text",
                                                        "decision","selected_sha256","selected_text")})
            out.append(dict(case=p,source=meta,negative=bad,targets=results))
    need(len(out)==10 and sum(counts.values())==60,"coverage")
    print(counts,file=sys.stderr)
    return dict(cases=out,configuration=counts)


if __name__=="__main__":
    print(json.dumps(test(*(Path(p).resolve(strict=True) for p in sys.argv[1:])),indent=2,sort_keys=True))
