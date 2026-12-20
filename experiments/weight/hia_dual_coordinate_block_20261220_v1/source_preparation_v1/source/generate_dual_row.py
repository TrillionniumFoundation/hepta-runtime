"""Emit one specified rounded dual-coordinate row; no exact monotonicity claim."""
from dual_layout import *
from dual_codegen_support import Ops

def append_row(b):
    o=Ops(b)
    spec=[("g","readbuf"),("out","mutbuf"),("d","usize"),("m","usize"),
          ("row","usize"),("first","usize")]
    c=b.fn("dual_update_one_row",spec,["read","write","trap"])
    rows_base=b.add(b.const(HEADER_BYTES),b.mul(b.add(b.mul(c["d"],b.const(2)),c["m"]),b.const(8)))
    row_bytes=b.mul(b.add(c["d"],b.const(1)),b.const(8))
    c["rowbase"]=b.add(rows_base,b.mul(c["row"],row_bytes))
    c["trace"]=b.add(b.add(b.const(OUT_HEADER_BYTES),
                           b.mul(b.add(b.mul(c["d"],b.const(2)),c["m"]),b.const(8))),
                       b.mul(c["row"],b.const(TRACE_BYTES)))
    c["global"]=b.add(c["first"],c["row"])
    lambda_base=b.add(b.const(OUT_HEADER_BYTES),b.mul(c["d"],b.const(8)))
    c["lambdaoff"]=o.index(lambda_base,c["global"])
    c["oldlambda"]=b.load(c["out"],c["lambdaoff"])
    c["rhs"]=b.load(c["g"],o.index(c["rowbase"],c["d"]))
    base=[(k,v.typ) for k,v in c.items()]

    def ts(c, field, value):
        o.store(c["out"],b.add(c["trace"],b.const(8*field)),value)
    def numerical_guard(test, stage, component, word, ctx):
        b.labels+=1;label="numeric_ok_"+str(b.labels)
        b.branch(test,label,list(ctx.values()),"numerical_failure",
                 [ctx["out"],ctx["trace"],b.const(stage,"u64"),b.cast(component,"u64"),word])
        return b.block(label,[(k,v.typ) for k,v in ctx.items()])

    ts(c,0,b.cast(c["global"],"u64"));ts(c,1,b.cast(c["row"],"u64"))
    ts(c,10,c["oldlambda"]);ts(c,11,c["oldlambda"])
    ts(c,12,b.const(U64_MAX,"u64"))
    scan=base+[("j","usize"),("dot","u64"),("q","u64")]
    b.jump("dot_norm",list(c.values())+[b.const(0),b.const(0,"u64"),b.const(0,"u64")])
    c=b.block("dot_norm",scan)
    b.branch(b.cmp("lt",c["j"],c["d"]),"dot_term",list(c.values()),"dot_done",list(c.values()))
    c=b.block("dot_term",scan)
    c["a"]=b.load(c["g"],o.index(c["rowbase"],c["j"]))
    c["x"]=b.load(c["out"],o.index(b.const(OUT_HEADER_BYTES),c["j"]))
    c["product"]=o.fmul(c["a"],c["x"])
    c=numerical_guard(o.finite(c["product"]),1,c["j"],c["product"],c)
    c["nextdot"]=o.fadd(c["dot"],c["product"])
    c=numerical_guard(o.finite(c["nextdot"]),2,c["j"],c["nextdot"],c)
    square=o.fmul(c["a"],c["a"])
    nextq=o.fadd(c["q"],square)
    b.jump("dot_norm",o.pass_values(c,base)+[b.add(c["j"],b.const(1)),c["nextdot"],nextq])
    c=b.block("dot_done",scan)
    ts(c,4,c["dot"]);ts(c,5,c["q"])
    b.branch(o.zero(c["q"]),"zero_row",list(c.values()),"positive_norm",list(c.values()))
    c=b.block("zero_row",scan)
    b.branch(o.nonnegative(c["rhs"]),"zero_redundant",list(c.values()),"zero_contradiction",list(c.values()))
    c=b.block("zero_redundant",scan)
    o.store(c["out"],c["lambdaoff"],b.const(0,"u64"))
    ts(c,2,b.const(2,"u64"));ts(c,11,b.const(0,"u64"))
    b.ret(b.const(0,"u32"))
    c=b.block("zero_contradiction",scan)
    ts(c,2,b.const(3,"u64"));b.ret(b.const(10,"u32"))
    c=b.block("positive_norm",scan)
    q_upper=b.op("select",[b.cmp("eq",c["d"],b.const(49)),
                           b.const(0x4048800000000000,"u64"),
                           b.const(0x4062600000000000,"u64")],"u64")
    norm_ok=b.all(b.cmp("ge",c["q"],b.const(ONE,"u64")),b.cmp("le",c["q"],q_upper))
    c=numerical_guard(norm_ok,8,b.const(U64_MAX),c["q"],c)
    exponent=o.band(b.binary("int.shr.checked",c["q"],b.const(52,"u64")),2047)
    scale=b.binary("int.sub.checked",exponent,b.const(1023,"u64"))
    mantissa=b.binary("bit.or",o.band(c["q"],FRAC),b.const(ONE,"u64"))
    reciprocal=b.call(RECIPROCAL_EXPORT,[mantissa],"u64")
    # All results stay normal. Subtracting exponent bits is exact binary scaling.
    c["inverse"]=b.binary("int.sub.checked",reciprocal,
                         b.binary("int.shl.checked",scale,b.const(52,"u64")))
    ts(c,6,c["inverse"])
    c["residual"]=o.fadd(c["dot"],o.neg(c["rhs"]))
    c=numerical_guard(o.finite(c["residual"]),3,b.const(U64_MAX),c["residual"],c)
    ts(c,7,c["residual"])
    c["ratio"]=o.fmul(c["residual"],c["inverse"])
    c=numerical_guard(o.finite(c["ratio"]),4,b.const(U64_MAX),c["ratio"],c)
    ts(c,8,c["ratio"])
    lower=o.neg(c["oldlambda"])
    raw_step=b.op("select",[o.less(c["ratio"],lower),lower,c["ratio"]],"u64")
    c["step"]=o.canonical_zero(raw_step)
    c["newlambda"]=o.canonical_zero(o.fadd(c["oldlambda"],c["step"]))
    ts(c,9,c["step"])
    c=numerical_guard(b.all(o.finite(c["newlambda"]),o.nonnegative(c["newlambda"])),
                      5,b.const(U64_MAX),c["newlambda"],c)
    staged=[(k,v.typ) for k,v in c.items() if k!="j"]
    # Every new x component is checked in scratch before any x/lambda commit.
    b.jump("stage_x",o.pass_values(c,staged)+[b.const(0)])
    stage_scan=staged+[("j","usize")]
    c=b.block("stage_x",stage_scan)
    b.branch(b.cmp("lt",c["j"],c["d"]),"stage_component",list(c.values()),
             "commit_start",o.pass_values(c,staged))
    c=b.block("stage_component",stage_scan)
    c["a_update"]=b.load(c["g"],o.index(c["rowbase"],c["j"]))
    c["x_before"]=b.load(c["out"],o.index(b.const(OUT_HEADER_BYTES),c["j"]))
    c["delta"]=o.fmul(c["step"],c["a_update"])
    c=numerical_guard(o.finite(c["delta"]),6,c["j"],c["delta"],c)
    c["x_after"]=o.fadd(c["x_before"],o.neg(c["delta"]))
    c=numerical_guard(o.finite(c["x_after"]),7,c["j"],c["x_after"],c)
    scratch_base=b.add(b.const(OUT_HEADER_BYTES),b.mul(b.add(c["d"],c["m"]),b.const(8)))
    o.store(c["out"],o.index(scratch_base,c["j"]),c["x_after"])
    b.jump("stage_x",o.pass_values(c,staged)+[b.add(c["j"],b.const(1))])
    c=b.block("commit_start",staged)
    b.jump("commit_x",list(c.values())+[b.const(0)])
    c=b.block("commit_x",stage_scan)
    b.branch(b.cmp("lt",c["j"],c["d"]),"commit_component",list(c.values()),
             "commit_lambda",o.pass_values(c,staged))
    c=b.block("commit_component",stage_scan)
    scratch_base=b.add(b.const(OUT_HEADER_BYTES),b.mul(b.add(c["d"],c["m"]),b.const(8)))
    value=b.load(c["out"],o.index(scratch_base,c["j"]))
    o.store(c["out"],o.index(b.const(OUT_HEADER_BYTES),c["j"]),value)
    b.jump("commit_x",o.pass_values(c,staged)+[b.add(c["j"],b.const(1))])
    c=b.block("commit_lambda",staged)
    o.store(c["out"],c["lambdaoff"],c["newlambda"])
    ts(c,11,c["newlambda"]);ts(c,2,b.const(1,"u64"))
    b.ret(b.const(0,"u32"))
    c=b.block("numerical_failure",[("out","mutbuf"),("trace","usize"),("stage","u64"),
                                   ("component","u64"),("word","u64")])
    ts(c,2,b.const(4,"u64"));ts(c,3,c["stage"]);ts(c,12,c["component"]);ts(c,13,c["word"])
    b.ret(b.const(11,"u32"));b.end()

