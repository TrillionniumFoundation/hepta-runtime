"""Text/AST consistency only. Does not import HIA compiler, oracle or case builders."""
from pathlib import Path
import ast,hashlib,json,re,os
ROOT=Path(__file__).resolve().parent
PARAM=re.compile(r"(v[0-9]+):([a-z0-9]+)")
OPS={
 "const","int.add.checked","int.sub.checked","int.mul.checked","int.shr.checked","int.shl.checked",
 "int.cast","bit.and","bit.or","bit.xor","compare.eq","compare.ne","compare.lt","compare.le",
 "compare.gt","compare.ge","bool.and","bool.or","select","call","buffer.len",
 "buffer.load.u64.le","buffer.store.u64.le","f64.bits.add.rne","f64.bits.mul.rne",
}
def params(text):
    pairs=[] if not text else [tuple(s.split(":")) for s in text.split(",")]
    assert all(PARAM.fullmatch(n+":"+t) for n,t in pairs)
    return pairs
def audit():
    source=ROOT/"source";syntax=[]
    for p in sorted(source.glob("*.py")):
        raw=p.read_bytes();ast.parse(raw,filename=str(p))
        syntax.append({"path":"source/"+p.name,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()})
    tree=ast.parse((source/"functional_cases.py").read_bytes())
    order=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign)
               and any(isinstance(t,ast.Name) and t.id=="CASE_ORDER" for t in n.targets))
    assert len(order)==len(set(order))==32
    raw=(source/"dual_coordinate_block.hepta").read_bytes()
    lines=raw.decode().splitlines();assert lines[0]=="hia-asm.v1 hepta.hia.program.fp64_words_research.v1 dual_coordinate_block_v1"
    functions={};fn=None;block=None
    for no,line in enumerate(lines[1:],2):
        if line.startswith("fn "):
            match=re.fullmatch(r"fn ([A-Za-z0-9_]+)\((.*?)\) -> \(([a-z0-9]+)\) effects\((.*?)\) entry\((.*?)\)",line)
            assert match,(no,line)
            name,p,returns,effects,entry=match.groups()
            assert name not in functions
            fn={"params":params(p),"return":returns,"effects":effects.split(","),"entry":entry,"blocks":{}}
            functions[name]=fn;block=None
        elif line.startswith("block "):
            match=re.fullmatch(r"block ([A-Za-z0-9_]+)\((.*?)\)",line);assert match,(no,line)
            label,p=match.groups();assert label not in fn["blocks"]
            block={"params":params(p),"lines":[]};fn["blocks"][label]=block
        elif line=="end":
            assert fn is not None;fn=None;block=None
        else:
            assert fn is not None and block is not None,(no,line)
            block["lines"].append((no,line.strip()))
    assert fn is None
    assert set(functions)=={"b49_reciprocal_one_two_rne","dual_validate_data","dual_update_one_row","hia_dual_coordinate_block_v1"}
    assert [t for _,t in functions["hia_dual_coordinate_block_v1"]["params"]]==["readbuf","readbuf","mutbuf"]
    counts={}
    for name,fn in functions.items():
        slots=dict(fn["params"]);edges=0;operations=0
        assert fn["blocks"][fn["entry"]]["params"]==fn["params"]
        for label,block in fn["blocks"].items():
            visible=dict(block["params"]);assert len(visible)==len(block["params"])
            slots.update(visible);terminated=False
            def use(arg):
                assert arg in visible,(name,label,"undefined",arg)
                return visible[arg]
            def edge(target,argtext):
                nonlocal edges
                assert target in fn["blocks"]
                args=[] if not argtext else argtext.split(",")
                assert [use(a) for a in args]==[t for _,t in fn["blocks"][target]["params"]],(name,label,target)
                edges+=1
            for no,line in block["lines"]:
                assert not terminated,(no,"after terminator")
                if line.startswith("jump "):
                    m=re.fullmatch(r"jump ([A-Za-z0-9_]+)\((.*?)\)",line);assert m
                    edge(*m.groups());terminated=True
                elif line.startswith("branch "):
                    m=re.fullmatch(r"branch (v[0-9]+) ([A-Za-z0-9_]+)\((.*?)\) ([A-Za-z0-9_]+)\((.*?)\)",line);assert m
                    test,yes,ya,nont,na=m.groups();assert use(test)=="bool"
                    edge(yes,ya);edge(nont,na);terminated=True
                elif line.startswith("ret("):
                    m=re.fullmatch(r"ret\((v[0-9]+)\)",line);assert m
                    assert use(m.group(1))==fn["return"];terminated=True
                else:
                    m=re.fullmatch(r"(_|v[0-9]+:[a-z0-9]+) = ([a-z0-9_.]+)\((.*?)\)(?: (\{.*\}))?",line);assert m,(no,line)
                    left,op,argtext,attrs=m.groups();assert op in OPS,(no,op)
                    args=[] if not argtext else argtext.split(",");types=[use(a) for a in args]
                    attributes={} if attrs is None else json.loads(attrs)
                    out=None if left=="_" else tuple(left.split(":"))
                    if op=="call":
                        callee=functions[attributes["function"]]
                        assert types==[t for _,t in callee["params"]],(no,types,callee["params"])
                        assert out is not None and out[1]==callee["return"]
                    if op=="buffer.load.u64.le":
                        assert types[0] in {"readbuf","mutbuf"} and types[1]=="usize" and out[1]=="u64"
                    if op=="buffer.store.u64.le":
                        assert types==["mutbuf","usize","u64"] and out is None
                    if op in {"f64.bits.add.rne","f64.bits.mul.rne"}:
                        assert types==["u64","u64"] and out[1]=="u64"
                    if out:
                        assert out[0] not in visible,(no,"duplicate local")
                        visible[out[0]]=out[1];slots[out[0]]=out[1]
                    operations+=1
            assert terminated,(name,label,"unterminated")
        slot_bytes=sum(16 if t in {"readbuf","mutbuf"} else 8 for t in slots.values())
        counts[name]={"blocks":len(fn["blocks"]),"edges":edges,"ops":operations,
                      "distinct_value_storage_bytes_lower_bound":slot_bytes}
        assert slot_bytes<49152
    return {"schema":"hepta.dual-block.static-source-audit.v1","passed":True,
            "scope":"Text SSA/call/selected-type/shape checks only; not HIA assembly verification or numerical qualification",
            "python_sources":syntax,"case_order":list(order),"function_inventory":counts,
            "generated_HIA":{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()},
            "compiler_native_reference_solver_model_calls":0}
def main():
    result=audit();raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
    with (ROOT/"STATIC_SOURCE_AUDIT.json").open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()

