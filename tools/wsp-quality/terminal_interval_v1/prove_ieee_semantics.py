"""Bridge the exact canonical HIA interval Core to IEEE binary64 comparisons."""
import argparse,hashlib,json,platform,time
from pathlib import Path
import z3
CORE_SHA="10401d7b61d6707e4a54703cf944ba95cbbc29468e22bd5ce08a68b95be52c74"
NATIVE_SHA="e6139107669e369ae743003c09e818d1f27863fb3dfdcb68517f8aadee2c6f64"
def pin(path):
    b=Path(path).read_bytes();return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def interpret(core,a,l,u):
    assert core["schema"]=="hepta.hia.program.v8" and core["exports"]==["wsp_terminal_interval"]
    assert len(core["functions"])==1
    fn=core["functions"][0]
    params=[{"name":n,"type":"u64"} for n in ("parent_action","lower_bits","upper_bits")]
    assert fn["name"]=="wsp_terminal_interval" and fn["params"]==params
    assert fn["effects"]==[] and fn["returns"]==["u64"] and len(fn["blocks"])==1
    block=fn["blocks"][0]
    assert block["id"]==fn["entry"]=="entry" and block["params"]==params and len(block["ops"])==29
    env={"parent_action":a,"lower_bits":l,"upper_bits":u}
    for op in block["ops"]:
        assert len(op["out"])==1
        out=op["out"][0];assert out["name"] not in env
        args=[env[n] for n in op["args"]];name=op["op"]
        if name=="const":
            value=op["attrs"]["value"]
            assert not args and out["type"]=="u64" and type(value) is int and 0<=value<2**64
            expression=z3.BitVecVal(value,64)
        else:
            assert op["attrs"]=={}
            if name=="compare.le":expression=z3.ULE(*args)
            elif name=="compare.ge":expression=z3.UGE(*args)
            elif name=="compare.gt":expression=z3.UGT(*args)
            elif name=="compare.eq":expression=args[0]==args[1]
            elif name=="bool.and":expression=z3.And(*args)
            elif name=="bool.or":expression=z3.Or(*args)
            elif name=="select":expression=z3.If(*args)
            else:raise ValueError("unsupported Core operation: "+name)
        if out["type"]=="u64":assert z3.is_bv(expression) and expression.size()==64
        elif out["type"]=="bool":assert z3.is_bool(expression)
        else:raise ValueError("unsupported Core type")
        env[out["name"]]=expression
    assert block["term"]=={"op":"ret","values":["result"]}
    return env["result"],env
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--core",type=Path,required=True);parser.add_argument("--out",type=Path,required=True)
    args=parser.parse_args();args.out.mkdir(parents=True,exist_ok=False)
    start,cpu=time.monotonic(),time.process_time()
    assert pin(args.core)["sha256"]==CORE_SHA
    core=json.loads(args.core.read_bytes())
    a,l,u=z3.BitVecs("parent_action lower_bits upper_bits",64)
    actual,env=interpret(core,a,l,u)
    lower,upper=[z3.fpBVToFP(word,z3.Float64()) for word in (l,u)]
    zero,half,one=[z3.FPVal(v,z3.Float64()) for v in (0,.5,1)]
    def valid(p):return z3.And(z3.Not(z3.fpIsNaN(p)),z3.Not(z3.fpIsInf(p)),z3.fpGEQ(p,zero),z3.fpLEQ(p,one))
    b=lambda n:z3.BitVecVal(n,64)
    bounds=z3.And(valid(lower),valid(upper))
    ordered=z3.And(bounds,z3.fpLEQ(lower,upper))
    terminal=z3.And(z3.UGE(a,b(4)),z3.ULE(a,b(5)))
    ambiguous=z3.And(ordered,z3.fpLEQ(lower,half),z3.fpGEQ(upper,half))
    terminal_choice=z3.If(z3.fpGT(lower,half),b(5),z3.If(z3.fpLT(upper,half),b(4),a))
    reference=z3.If(z3.UGT(a,b(5)),b(7),
        z3.If(z3.Not(bounds),b(6),
            z3.If(z3.fpGT(lower,upper),b(8),
                z3.If(z3.ULT(a,b(4)),a,terminal_choice))))
    zero_words=lambda w:z3.Or(w==b(0),w==b(1<<63))
    queries=[
        ("all_words_reference_counterexample",actual!=reference,"unsat"),
        ("endpoint_validity_counterexample",env["bounds_valid"]!=bounds,"unsat"),
        ("valid_interval_order_counterexample",z3.And(bounds,env["ordered"]!=z3.fpLEQ(lower,upper)),"unsat"),
        ("valid_nonterminal_preservation_counterexample",z3.And(ordered,z3.ULE(a,b(3)),actual!=a),"unsat"),
        ("ambiguous_terminal_preservation_counterexample",z3.And(terminal,ambiguous,actual!=a),"unsat"),
        ("invalid_action_priority_counterexample",z3.And(z3.UGT(a,b(5)),actual!=b(7)),"unsat"),
        ("signed_zero_order_counterexample",z3.And(a==b(5),zero_words(l),zero_words(u),actual!=b(4)),"unsat"),
        ("half_point_parent_preservation_counterexample",z3.And(terminal,z3.fpEQ(lower,half),z3.fpEQ(upper,half),actual!=a),"unsat"),
        ("valid_terminal_nonempty",z3.And(terminal,ordered),"sat"),
        ("invalid_endpoint_nonempty",z3.And(a==b(5),z3.Not(bounds)),"sat"),
        ("reversed_valid_interval_nonempty",z3.And(a==b(5),bounds,z3.fpGT(lower,upper)),"sat"),
        ("strict_positive_nonempty",z3.And(a==b(4),ordered,z3.fpGT(lower,half)),"sat"),
        ("strict_negative_nonempty",z3.And(a==b(5),ordered,z3.fpLT(upper,half)),"sat"),
        ("ambiguous_terminal_nonempty",z3.And(a==b(5),ambiguous),"sat")]
    checks=[]
    for name,formula,expected in queries:
        solver=z3.Solver();solver.set(timeout=10000);solver.add(formula)
        query=args.out/(name+".smt2");query.write_text(solver.to_smt2())
        qcpu,qwall=time.process_time(),time.monotonic();status=str(solver.check())
        row={"name":name,"expected":expected,"status":status,"query":pin(query),
             "CPU_seconds":time.process_time()-qcpu,"wall_seconds":time.monotonic()-qwall}
        if status=="sat":
            model=solver.model()
            row["witness_u64_hex"]={name:f"{model.eval(word,model_completion=True).as_long():016x}"
                                    for name,word in (("parent_action",a),("lower_bits",l),("upper_bits",u))}
        if status=="unknown":row["reason_unknown"]=solver.reason_unknown()
        checks.append(row)
        (args.out/"CHECKS.private.json").write_text(json.dumps(checks,sort_keys=True,indent=2)+"\n")
        assert status==expected,(name,status,expected)
    libraries=sorted({line.split()[-1] for line in Path("/proc/self/maps").read_text().splitlines() if "libz3" in line and "/" in line})
    assert len(libraries)==1
    result={"schema":"hepta.wsp.interval-terminal-ieee-core-proof.v1","proved":True,
        "domain":"all2^192 triples of u64 action/lower-word/upper-word in the identified SMT semantics",
        "core":pin(args.core),"source":pin(__file__),"native_sha256_for_separate_lowering_proof":NATIVE_SHA,
        "checker":{"name":"Z3","version":z3.get_version_string(),"python":platform.python_version(),
                   "binding":pin(z3.__file__),"library":pin(libraries[0])},
        "checks":checks,"new_native_calls":0,"new_Actor_calls":0,"new_worlds":0,"new_entropy":0,"GPU_used":False,
        "CPU_seconds":time.process_time()-cpu,"wall_seconds":time.monotonic()-start,
        "semantics":{"priority":"action>5:7; invalid endpoint:6; reversed valid endpoints:8; then action routing",
                     "valid_nonterminal":"0..3 unchanged","terminal":"L>.5 selects5; U<.5 selects4; otherwise parent",
                     "half_point":"[.5,.5] preserves parent","signed_zero":"both signs valid and equal for order"},
        "assumptions":["The pinned small interpreter implements the admitted unsigned Core operations faithfully.",
                       "The identified Python runtime and Z3 bit-vector/Float64 semantics are trusted.",
                       "The separate supplied-ELF proof binds this exact Core to the retained ELF under its stated ABI/loader assumptions."],
        "unproved":["No calibration or coverage validity of supplied intervals.",
                    "No model quality, market return, population gate or deployment permission.",
                    "No kernel proof of Z3/Python or complete hardware ISA semantics.",
                    "No actual calibration, Actor, rollout or holdout experiment is added."]}
    (args.out/"RESULT.public.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"proved":True,"queries":len(checks),"CPU_seconds":result["CPU_seconds"]}))
if __name__=="__main__":main()
