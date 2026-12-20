"""Finite-block target: schedule binding, preflight, state publication, fixed rows."""
from dual_layout import *
from dual_codegen_support import Ops

def append_entry(b):
    o=Ops(b)
    c=b.fn(TARGET,[("g","readbuf"),("expected","readbuf"),("out","mutbuf")],
           ["read","write","trap"])
    for name,buf in (("ilen","g"),("elen","expected"),("olen","out")):
        c[name]=b.op("buffer.len",[c[buf]],"usize")
    c=b.guard(b.all(b.cmp("ge",c["ilen"],b.const(HEADER_BYTES)),
                    b.cmp("eq",c["elen"],b.const(HEADER_BYTES))),2,c)
    for i,name in enumerate(INPUT_FIELDS):
        c[name]=b.load(c["g"],b.const(i*8))
    metadata=[b.cmp("eq",c[name],b.const(value,"u64")) for name,value in
              (("magic",MAGIC),("version",VERSION),("arithmetic_profile",ARITHMETIC_PROFILE),
               ("reserved0",0),("reserved1",0))]
    metadata.append(b.any(b.cmp("eq",c["dimension"],b.const(49,"u64")),
                          b.cmp("eq",c["dimension"],b.const(147,"u64"))))
    c=b.guard(b.all(*metadata),1,c)
    count_checks=[
        b.cmp("ge",c["total_rows"],b.const(1,"u64")),
        b.cmp("le",c["total_rows"],b.const(MAX_ROWS,"u64")),
        b.cmp("ge",c["block_rows"],b.const(1,"u64")),
        b.cmp("le",c["block_rows"],b.const(MAX_BLOCK_ROWS,"u64")),
        b.cmp("lt",c["first_row"],c["total_rows"]),
        b.cmp("ge",c["sweep_count"],b.const(1,"u64")),
        b.cmp("le",c["sweep_count"],b.const(MAX_SWEEPS,"u64")),
        b.cmp("lt",c["sweep_index"],c["sweep_count"]),
    ]
    c=b.guard(b.all(*count_checks),2,c)
    c=b.guard(b.cmp("le",b.add(c["first_row"],c["block_rows"]),c["total_rows"]),2,c)
    d,m,n=c["dimension"],c["total_rows"],c["block_rows"]
    ilen=b.add(b.const(HEADER_BYTES,"u64"),b.mul(
        b.add(b.add(b.mul(d,b.const(2,"u64")),m),b.mul(n,b.add(d,b.const(1,"u64")))),b.const(8,"u64")))
    olen=b.add(b.add(b.const(OUT_HEADER_BYTES,"u64"),
                      b.mul(b.add(b.mul(d,b.const(2,"u64")),m),b.const(8,"u64"))),
                b.mul(n,b.const(TRACE_BYTES,"u64")))
    c["calculated_input_bytes"]=ilen;c["calculated_output_bytes"]=olen
    c=b.guard(b.all(
        b.cmp("eq",b.cast(c["ilen"],"u64"),c["calculated_input_bytes"]),
        b.cmp("eq",b.cast(c["olen"],"u64"),c["calculated_output_bytes"]),
        b.cmp("eq",c["input_bytes"],c["calculated_input_bytes"]),
        b.cmp("eq",c["output_bytes"],c["calculated_output_bytes"]),
        b.cmp("eq",c["state_words"],b.add(c["dimension"],c["total_rows"])),
        b.cmp("eq",c["row_bytes"],b.mul(b.add(c["dimension"],b.const(1,"u64")),b.const(8,"u64")))
    ),2,c)
    expected_completed=b.add(b.mul(c["sweep_index"],c["total_rows"]),c["first_row"])
    c=b.guard(b.cmp("eq",c["completed_before"],expected_completed),6,c)
    basic=[("g","readbuf"),("out","mutbuf"),("d","usize"),("m","usize"),("n","usize"),
           ("first","usize"),("sweep","usize"),("K","usize"),("completed","usize")]
    args=[c["g"],c["out"]]+[b.cast(c[name],"usize") for name in
           ("dimension","total_rows","block_rows","first_row","sweep_index","sweep_count","completed_before")]
    binding=basic+[("expected","readbuf"),("i","usize")]
    b.jump("binding",args+[c["expected"],b.const(0)])
    c=b.block("binding",binding)
    b.branch(b.cmp("lt",c["i"],b.const(HEADER_BYTES//8)),"binding_word",list(c.values()),
             "digest_start",o.pass_values(c,basic))
    c=b.block("binding_word",binding)
    off=b.mul(c["i"],b.const(8))
    c=b.guard(b.cmp("eq",b.load(c["g"],off),b.load(c["expected"],off)),3,c)
    b.jump("binding",o.pass_values(c,basic)+[c["expected"],b.add(c["i"],b.const(1))])
    c=b.block("digest_start",basic)
    scan=basic+[("i","usize")]
    b.jump("digest_scan",list(c.values())+[b.const(0)])
    c=b.block("digest_scan",scan)
    b.branch(b.cmp("lt",c["i"],b.const(len(BINDING_ROLES))),"digest_role",list(c.values()),
             "validate",o.pass_values(c,basic))
    c=b.block("digest_role",scan)
    at=b.add(b.const(128),b.mul(c["i"],b.const(32)))
    word=b.load(c["g"],at)
    for delta in (8,16,24):
        word=b.binary("bit.or",word,b.load(c["g"],at,delta))
    initial=b.all(b.cmp("eq",c["first"],b.const(0)),b.cmp("eq",c["sweep"],b.const(0)))
    should_zero=b.all(initial,b.cmp("eq",c["i"],b.const(5)))
    matches=b.op("select",[should_zero,b.cmp("eq",word,b.const(0,"u64")),
                           b.cmp("ne",word,b.const(0,"u64"))],"bool")
    c=b.guard(matches,6,c)
    b.jump("digest_scan",o.pass_values(c,basic)+[b.add(c["i"],b.const(1))])
    c=b.block("validate",basic)
    status=b.call("dual_validate_data",[c[k] for k in ("g","d","m","n","first","sweep")])
    b.branch(b.cmp("eq",status,b.const(0,"u32")),"zero_output_start",list(c.values()),
             "preflight_failure",[status])
    c=b.block("zero_output_start",basic)
    b.jump("zero_output",list(c.values())+[b.const(0)])
    c=b.block("zero_output",scan)
    total=b.op("buffer.len",[c["out"]],"usize")
    b.branch(b.cmp("lt",c["i"],total),"zero_word",list(c.values()),
             "write_header",o.pass_values(c,basic))
    c=b.block("zero_word",scan)
    o.store(c["out"],c["i"],b.const(0,"u64"))
    b.jump("zero_output",o.pass_values(c,basic)+[b.add(c["i"],b.const(8))])
    c=b.block("write_header",basic)
    for offset,value in ((0,OUT_MAGIC),(8,VERSION),(16,0),(24,0),(88,0),(96,0),(120,U64_MAX)):
        o.header_store(c["out"],offset,b.const(value,"u64"))
    for offset,name in ((32,"d"),(40,"m"),(48,"n"),(56,"first"),(64,"sweep"),(72,"K"),
                        (80,"completed"),(104,"first"),(112,"sweep")):
        o.header_store(c["out"],offset,b.cast(c[name],"u64"))
    b.jump("copy_bindings",list(c.values())+[b.const(128)])
    c=b.block("copy_bindings",scan)
    b.branch(b.cmp("lt",c["i"],b.const(HEADER_BYTES)),"copy_binding_word",list(c.values()),
             "copy_state_start",o.pass_values(c,basic))
    c=b.block("copy_binding_word",scan)
    o.store(c["out"],c["i"],b.load(c["g"],c["i"]))
    b.jump("copy_bindings",o.pass_values(c,basic)+[b.add(c["i"],b.const(8))])
    c=b.block("copy_state_start",basic)
    b.jump("copy_state",list(c.values())+[b.const(0)])
    c=b.block("copy_state",scan)
    b.branch(b.cmp("lt",c["i"],b.add(c["d"],c["m"])),"copy_state_word",list(c.values()),
             "rows_start",o.pass_values(c,basic))
    c=b.block("copy_state_word",scan)
    source=b.add(b.const(HEADER_BYTES),b.mul(b.add(c["d"],c["i"]),b.const(8)))
    destination=o.index(b.const(OUT_HEADER_BYTES),c["i"])
    o.store(c["out"],destination,b.load(c["g"],source))
    b.jump("copy_state",o.pass_values(c,basic)+[b.add(c["i"],b.const(1))])
    c=b.block("rows_start",basic)
    b.jump("rows",list(c.values())+[b.const(0)])
    c=b.block("rows",scan)
    b.branch(b.cmp("lt",c["i"],c["n"]),"attempt",list(c.values()),"success",[])
    c=b.block("attempt",scan)
    o.header_store(c["out"],96,b.cast(b.add(c["i"],b.const(1)),"u64"))
    c["status"]=b.call("dual_update_one_row",[c[k] for k in ("g","out","d","m","i","first")])
    outcome=scan+[("status","u32")]
    b.branch(b.cmp("eq",c["status"],b.const(0,"u32")),"row_committed",list(c.values()),
             "row_failed",list(c.values()))
    c=b.block("row_committed",outcome)
    committed=b.add(c["i"],b.const(1))
    cursor=b.add(c["first"],committed)
    wrapped=b.cmp("eq",cursor,c["m"])
    next_cursor=b.op("select",[wrapped,b.const(0),cursor],"usize")
    next_sweep=b.op("select",[wrapped,b.add(c["sweep"],b.const(1)),c["sweep"]],"usize")
    o.header_store(c["out"],88,b.cast(committed,"u64"))
    o.header_store(c["out"],104,b.cast(next_cursor,"u64"))
    o.header_store(c["out"],112,b.cast(next_sweep,"u64"))
    b.jump("rows",o.pass_values(c,basic)+[committed])
    c=b.block("row_failed",outcome)
    trace=b.add(b.add(b.const(OUT_HEADER_BYTES),
                       b.mul(b.add(b.mul(c["d"],b.const(2)),c["m"]),b.const(8))),
                   b.mul(c["i"],b.const(TRACE_BYTES)))
    o.header_store(c["out"],16,b.cast(c["status"],"u64"))
    o.header_store(c["out"],24,b.load(c["out"],trace,24))
    o.header_store(c["out"],120,b.cast(b.add(c["first"],c["i"]),"u64"))
    b.ret(c["status"])
    c=b.block("preflight_failure",[("status","u32")]);b.ret(c["status"])
    b.block("success",[]);b.ret(b.const(0,"u32"));b.end()

