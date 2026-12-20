"""All semantic input checks precede every target output store."""
from dual_layout import HEADER_BYTES, ONE, MAG
from dual_codegen_support import Ops

def append_validation(b):
    o=Ops(b)
    basic=[("g","readbuf"),("d","usize"),("m","usize"),("n","usize"),
           ("first","usize"),("sweep","usize")]
    c=b.fn("dual_validate_data",basic,["read","trap"])
    b.jump("state_vectors",list(c.values())+[b.const(0)])
    scan=basic+[("i","usize")]
    c=b.block("state_vectors",scan)
    b.branch(b.cmp("lt",c["i"],c["d"]),"state_word",list(c.values()),
             "lambda_start",o.pass_values(c,basic))
    c=b.block("state_word",scan)
    v=b.load(c["g"],o.index(b.const(HEADER_BYTES),c["i"]))
    x=b.load(c["g"],o.index(b.add(b.const(HEADER_BYTES),b.mul(c["d"],b.const(8))),c["i"]))
    initial=b.all(b.cmp("eq",c["first"],b.const(0)),b.cmp("eq",c["sweep"],b.const(0)))
    valid_initial=b.any(b.cmp("eq",initial,b.const(False,"bool")),b.cmp("eq",v,x))
    c["v"]=v;c["x"]=x;c["valid_initial"]=valid_initial
    c=b.guard(b.all(o.finite(c["v"]),o.finite(c["x"])),4,c)
    c=b.guard(c["valid_initial"],6,c)
    b.jump("state_vectors",o.pass_values(c,basic)+[b.add(c["i"],b.const(1))])
    c=b.block("lambda_start",basic)
    b.jump("lambda_scan",list(c.values())+[b.const(0)])
    c=b.block("lambda_scan",scan)
    b.branch(b.cmp("lt",c["i"],c["m"]),"lambda_word",list(c.values()),
             "matrix_start",o.pass_values(c,basic))
    c=b.block("lambda_word",scan)
    base=b.add(b.const(HEADER_BYTES),b.mul(c["d"],b.const(16)))
    c["lambda"]=b.load(c["g"],o.index(base,c["i"]))
    c=b.guard(b.all(o.finite(c["lambda"]),o.nonnegative(c["lambda"])),4,c)
    initial=b.all(b.cmp("eq",c["first"],b.const(0)),b.cmp("eq",c["sweep"],b.const(0)))
    c=b.guard(b.any(b.cmp("eq",initial,b.const(False,"bool")),
                    b.cmp("eq",c["lambda"],b.const(0,"u64"))),6,c)
    b.jump("lambda_scan",o.pass_values(c,basic)+[b.add(c["i"],b.const(1))])
    c=b.block("matrix_start",basic)
    b.jump("matrix_rows",list(c.values())+[b.const(0)])
    c=b.block("matrix_rows",scan)
    b.branch(b.cmp("lt",c["i"],c["n"]),"matrix_row",list(c.values()),"success",[])
    c=b.block("matrix_row",scan)
    rows_base=b.add(b.const(HEADER_BYTES),b.mul(b.add(b.mul(c["d"],b.const(2)),c["m"]),b.const(8)))
    row_bytes=b.mul(b.add(c["d"],b.const(1)),b.const(8))
    row_base=b.add(rows_base,b.mul(c["i"],row_bytes))
    extended=scan+[("rowbase","usize"),("j","usize"),("nonzero","bool"),("unit","bool")]
    b.jump("coefficients",list(c.values())+[row_base,b.const(0),b.const(False,"bool"),b.const(False,"bool")])
    c=b.block("coefficients",extended)
    b.branch(b.cmp("lt",c["j"],c["d"]),"coefficient",list(c.values()),
             "right_side",list(c.values()))
    c=b.block("coefficient",extended)
    c["a"]=b.load(c["g"],o.index(c["rowbase"],c["j"]))
    c=b.guard(b.cmp("le",o.band(c["a"],MAG),b.const(ONE,"u64")),5,c)
    nonzero=b.any(c["nonzero"],b.cmp("ne",o.band(c["a"],MAG),b.const(0,"u64")))
    unit=b.any(c["unit"],b.cmp("eq",o.band(c["a"],MAG),b.const(ONE,"u64")))
    b.jump("coefficients",o.pass_values(c,scan)+[c["rowbase"],b.add(c["j"],b.const(1)),nonzero,unit])
    c=b.block("right_side",extended)
    rhs=b.load(c["g"],o.index(c["rowbase"],c["d"]))
    c["rhs"]=rhs
    c=b.guard(b.all(o.finite(c["rhs"]),
                    b.any(b.cmp("eq",c["nonzero"],b.const(False,"bool")),c["unit"])),5,c)
    b.jump("matrix_rows",o.pass_values(c,basic)+[b.add(c["i"],b.const(1))])
    b.block("success",[]);b.ret(b.const(0,"u32"));b.end()

