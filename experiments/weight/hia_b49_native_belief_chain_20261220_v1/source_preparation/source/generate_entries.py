"""Emit two bounded borrowed-buffer entries; all semantic input checks precede stores."""
from belief_layout import *

def append_entry(b, head):
    magic=HEAD_MAGIC if head else PROBE_MAGIC
    row_bytes=HEAD_ROW_BYTES if head else 8
    weights=WEIGHTS if head else 0
    maximum=MAX_HEAD_ROWS if head else MAX_PROBE_ROWS
    body_start=HEADER_BYTES+(WEIGHT_BYTES if head else 0)
    name="hia_saved_b49_sigmoid_chain_v1" if head else "hia_b49_sigmoid_probe_v1"
    def at(i,start,width):
        return b.add(b.const(start),b.mul(i,b.const(width)))
    def store(out,offset,value):
        b.op("buffer.store.u64.le",[out,b.const(offset),value])
    c=b.fn(name,[("g","readbuf"),("expected","readbuf"),("out","mutbuf")],["read","write","trap"])
    for k,v in (("ilen","g"),("elen","expected"),("olen","out")):
        c[k]=b.op("buffer.len",[c[v]],"usize")
    c=b.guard(b.all(b.cmp("ge",c["ilen"],b.const(HEADER_BYTES)),
                    b.cmp("eq",c["elen"],b.const(HEADER_BYTES))),2,c)
    for k,offset in (("magic",0),("version",8),("n",16),("row",24),
                     ("weights",32),("word",40),("total",48),("reserved",56)):
        c[k]=b.load(c["g"],b.const(offset))
    metadata=[b.cmp("eq",c[k],b.const(v,"u64")) for k,v in
              (("magic",magic),("version",VERSION),("row",row_bytes),
               ("weights",weights),("word",8),("reserved",0))]
    c=b.guard(b.all(*metadata),1,c)
    c=b.guard(b.all(b.cmp("ge",c["n"],b.const(1,"u64")),
                    b.cmp("le",c["n"],b.const(maximum,"u64")),
                    b.cmp("ge",c["total"],c["n"]),
                    b.cmp("le",c["total"],b.const(MAX_TOTAL_STATES,"u64"))),2,c)
    ilen=b.add(b.const(body_start,"u64"),b.mul(c["n"],b.const(row_bytes,"u64")))
    olen=b.add(b.const(OUT_HEADER_BYTES,"u64"),b.mul(c["n"],b.const(OUT_ROW_BYTES,"u64")))
    c=b.guard(b.all(b.cmp("eq",b.cast(c["ilen"],"u64"),ilen),
                    b.cmp("eq",b.cast(c["olen"],"u64"),olen)),2,c)
    binding=[("g","readbuf"),("expected","readbuf"),("out","mutbuf"),
             ("n","usize"),("total","usize"),("i","usize")]
    b.jump("binding",[c["g"],c["expected"],c["out"],b.cast(c["n"],"usize"),
                       b.cast(c["total"],"usize"),b.const(0)])
    c=b.block("binding",binding)
    basic=[("g","readbuf"),("out","mutbuf"),("n","usize"),("total","usize")]
    b.branch(b.cmp("lt",c["i"],b.const(HEADER_BYTES//8)), "binding_word",list(c.values()),
             "bound",[c["g"],c["out"],c["n"],c["total"]])
    c=b.block("binding_word",binding)
    off=b.mul(c["i"],b.const(8))
    c=b.guard(b.cmp("eq",b.load(c["g"],off),b.load(c["expected"],off)),3,c)
    b.jump("binding",[c["g"],c["expected"],c["out"],c["n"],c["total"],b.add(c["i"],b.const(1))])
    c=b.block("bound",basic)
    rows=basic+[("i","usize")]
    if head:
        b.jump("weights",list(c.values())+[b.const(0)])
        c=b.block("weights",rows)
        b.branch(b.cmp("lt",c["i"],b.const(WEIGHTS)), "weight",list(c.values()),
                 "rows_start",[c[k] for k,_ in basic])
        c=b.block("weight",rows)
        w=b.load(c["g"],at(c["i"],HEADER_BYTES,8))
        finite=b.cmp("ne",b.binary("bit.and",w,b.const(0x7f800000,"u64")),b.const(0x7f800000,"u64"))
        c=b.guard(b.all(b.cmp("le",w,b.const(0xffffffff,"u64")),finite),4,c)
        b.jump("weights",[c[k] for k,_ in basic]+[b.add(c["i"],b.const(1))])
        c=b.block("rows_start",basic)
    b.jump("validate_rows",list(c.values())+[b.const(0)])
    c=b.block("validate_rows",rows)
    b.branch(b.cmp("lt",c["i"],c["n"]), "validate_row",list(c.values()),
             "validated",[c[k] for k,_ in basic])
    c=b.block("validate_row",rows)
    if head:
        status=b.call("b49_validate_hidden_row",[c["g"],c["i"]])
        b.branch(b.cmp("eq",status,b.const(0,"u32")),"row_valid",list(c.values()),"validation_failure",[status])
        c=b.block("row_valid",rows)
    else:
        z=b.load(c["g"],at(c["i"],HEADER_BYTES,8))
        finite=b.cmp("ne",b.binary("bit.and",z,b.const(EXP,"u64")),b.const(EXP,"u64"))
        c=b.guard(finite,6,c)
    b.jump("validate_rows",[c[k] for k,_ in basic]+[b.add(c["i"],b.const(1))])
    c=b.block("validated",basic)
    for offset,value in ((0,OUT_MAGIC),(8,VERSION),(24,OUT_ROW_BYTES),(32,magic),(48,0),(56,0)):
        store(c["out"],offset,b.const(value,"u64"))
    store(c["out"],16,b.cast(c["n"],"u64"));store(c["out"],40,b.cast(c["total"],"u64"))
    for index in range(4):
        store(c["out"],64+8*index,b.load(c["g"],b.const(64+8*index)))
        store(c["out"],96+8*index,b.load(c["g"],b.const(160+8*index)))
    b.jump("emit_rows",list(c.values())+[b.const(0)])
    c=b.block("emit_rows",rows)
    b.branch(b.cmp("lt",c["i"],c["n"]), "emit_row",list(c.values()),"success",[])
    c=b.block("emit_row",rows)
    if head:
        z=b.call("b49_sequential_dot48",[c["g"],at(c["i"],body_start,row_bytes)],"u64")
    else:
        z=b.load(c["g"],at(c["i"],body_start,row_bytes))
    b.call("b49_emit_sigmoid_record",[z,c["out"],at(c["i"],OUT_HEADER_BYTES,OUT_ROW_BYTES)])
    b.jump("emit_rows",[c[k] for k,_ in basic]+[b.add(c["i"],b.const(1))])
    if head:
        c=b.block("validation_failure",[("status","u32")]);b.ret(c["status"])
    b.block("success",[]);b.ret(b.const(0,"u32"));b.end()

