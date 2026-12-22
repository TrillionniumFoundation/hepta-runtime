"""Generate native HIA endpoint-label Q-word swap; no floating arithmetic."""
from hia_builder import Builder
TARGET = "hia_endpoint_label_qswap_v1"
MAGIC = int.from_bytes(b"HIAASWI1", "little")
OUT_MAGIC = int.from_bytes(b"HIAASWO1", "little")
EXP = 0x7ff0000000000000
SIGN = 0x8000000000000000
ABS = 0x7fffffffffffffff
ONE = 0x3ff0000000000000
HALF = 0x3fe0000000000000
MAX_N = 2048
IN_RECORD = 72
OUT_RECORD = 64

def source_text():
    b = Builder()
    b.lines[0] = "hia-asm.v1 hepta.hia.program.v9 endpoint_label_qswap_v1"
    spec = [("g","readbuf"),("out","mutbuf")]
    common = spec + [("n","usize")]
    vals = lambda c, shape: [c[k] for k,_ in shape]
    store = lambda g, at, word: b.op("buffer.store.u64.le",[g,at,word])
    row = lambda i: b.add(b.const(64),b.mul(i,b.const(IN_RECORD)))
    outrow = lambda i: b.add(b.const(64),b.mul(i,b.const(OUT_RECORD)))
    finite = lambda w: b.cmp("ne",b.binary("bit.and",w,b.const(EXP,"u64")),b.const(EXP,"u64"))
    magnitude = lambda w: b.binary("bit.and",w,b.const(ABS,"u64"))
    def order_key(word):
        norm = b.op("select",[b.cmp("eq",magnitude(word),b.const(0,"u64")),b.const(0,"u64"),word],"u64")
        nonnegative = b.cmp("eq",b.binary("bit.and",norm,b.const(SIGN,"u64")),b.const(0,"u64"))
        return b.op("select",[nonnegative,b.binary("bit.xor",norm,b.const(SIGN,"u64")),b.op("bit.not",[norm],"u64")],"u64")
    c = b.fn(TARGET,spec,["read","write","trap"])
    c["glen"] = b.op("buffer.len",[c["g"]],"usize")
    c["olen"] = b.op("buffer.len",[c["out"]],"usize")
    c = b.guard(b.cmp("ge",c["glen"],b.const(64)),1,c)
    for k,off in (("magic",0),("version",8),("nw",16),("is",24),("os",32),("qwidth",40),("reserved0",48),("reserved1",56)):
        c[k] = b.load(c["g"],b.const(off))
    c = b.guard(b.all(*[b.cmp("eq",c[k],b.const(v,"u64")) for k,v in (
        ("magic",MAGIC),("version",1),("is",IN_RECORD),("os",OUT_RECORD),("qwidth",6),("reserved0",0),("reserved1",0))]),2,c)
    c = b.guard(b.all(b.cmp("ge",c["nw"],b.const(1,"u64")),b.cmp("le",c["nw"],b.const(MAX_N,"u64"))),3,c)
    c["n"] = b.cast(c["nw"],"usize")
    c = b.guard(b.all(b.cmp("eq",c["glen"],b.add(b.const(64),b.mul(c["n"],b.const(IN_RECORD)))),
                     b.cmp("eq",c["olen"],b.add(b.const(64),b.mul(c["n"],b.const(OUT_RECORD))))),1,c)
    # Validate every row before any output mutation.
    scan = common + [("i","usize")]
    b.jump("scan_rows",vals(c,common)+[b.const(0)])
    c = b.block("scan_rows",scan)
    b.branch(b.cmp("lt",c["i"],c["n"]),"scan_init",vals(c,scan),"initialize",vals(c,common))
    c = b.block("scan_init",scan)
    floats = scan + [("k","usize")]
    b.jump("scan_q",vals(c,scan)+[b.const(0)])
    c = b.block("scan_q",floats)
    b.branch(b.cmp("lt",c["k"],b.const(6)),"scan_q_one",vals(c,floats),"row_guards",vals(c,scan))
    c = b.block("scan_q_one",floats)
    word = b.load(c["g"],b.add(row(c["i"]),b.mul(c["k"],b.const(8))))
    c = b.guard(finite(word),4,c)
    b.jump("scan_q",vals(c,scan)+[b.add(c["k"],b.const(1))])
    c = b.block("row_guards",scan)
    c["p"] = b.load(c["g"],row(c["i"]),48)
    c = b.guard(b.all(b.cmp("le",magnitude(c["p"]),b.const(ONE,"u64")),
                     b.any(b.cmp("eq",b.binary("bit.and",c["p"],b.const(SIGN,"u64")),b.const(0,"u64")),
                           b.cmp("eq",magnitude(c["p"]),b.const(0,"u64")))),5,c)
    c["mask"] = b.load(c["g"],row(c["i"]),56)
    c = b.guard(b.all(b.cmp("le",c["mask"],b.const(63,"u64")),
                     b.cmp("eq",b.binary("bit.and",c["mask"],b.const(49,"u64")),b.const(49,"u64"))),6,c)
    c["q0"] = b.load(c["g"],row(c["i"]))
    c = b.guard(b.cmp("eq",magnitude(c["q0"]),b.const(0,"u64")),7,c)
    c["q4"] = b.load(c["g"],row(c["i"]),32)
    c["q5"] = b.load(c["g"],row(c["i"]),40)
    c = b.guard(b.all(b.cmp("eq",magnitude(c["q4"]),magnitude(c["q5"])),
                     b.any(b.cmp("eq",magnitude(c["q4"]),b.const(0,"u64")),
                           b.cmp("eq",b.binary("bit.xor",c["q4"],c["q5"]),b.const(SIGN,"u64")))),8,c)
    c["parent"] = b.load(c["g"],row(c["i"]),64)
    arg = scan + [("mask","u64"),("parent","u64"),("j","usize"),("best","u64"),("action","u64")]
    b.jump("parent_argmax",vals(c,scan)+[c["mask"],c["parent"],b.const(1),b.const(SIGN,"u64"),b.const(0,"u64")])
    c = b.block("parent_argmax",arg)
    b.branch(b.cmp("lt",c["j"],b.const(6)),"parent_argmax_one",vals(c,arg),"parent_identity",vals(c,scan)+[c["parent"],c["action"]])
    c = b.block("parent_argmax_one",arg)
    key = order_key(b.load(c["g"],b.add(row(c["i"]),b.mul(c["j"],b.const(8)))))
    bit = b.binary("bit.and",b.binary("int.shr.checked",c["mask"],b.cast(c["j"],"u64")),b.const(1,"u64"))
    replace = b.all(b.cmp("eq",bit,b.const(1,"u64")),b.cmp("gt",key,c["best"]))
    best = b.op("select",[replace,key,c["best"]],"u64")
    action = b.op("select",[replace,b.cast(c["j"],"u64"),c["action"]],"u64")
    b.jump("parent_argmax",vals(c,scan)+[c["mask"],c["parent"],b.add(c["j"],b.const(1)),best,action])
    c = b.block("parent_identity",scan+[("parent","u64"),("action","u64")])
    c = b.guard(b.cmp("eq",c["parent"],c["action"]),9,c)
    b.jump("scan_rows",vals(c,common)+[b.add(c["i"],b.const(1))])
    c = b.block("initialize",common)
    for off,v in ((0,OUT_MAGIC),(8,1),(24,OUT_RECORD),(32,0),(40,6),(48,0),(56,0)):
        store(c["out"],b.const(off),b.const(v,"u64"))
    store(c["out"],b.const(16),b.cast(c["n"],"u64"))
    work = common+[("i","usize"),("swaps","u64")]
    b.jump("rows",vals(c,common)+[b.const(0),b.const(0,"u64")])
    c = b.block("rows",work)
    b.branch(b.cmp("lt",c["i"],c["n"]),"copy_init",vals(c,work),"finish",[c["out"],c["swaps"]])
    c = b.block("copy_init",work)
    parent = b.load(c["g"],row(c["i"]),64)
    p = b.load(c["g"],row(c["i"]),48)
    above_half = b.all(b.cmp("eq",b.binary("bit.and",p,b.const(SIGN,"u64")),b.const(0,"u64")),
                       b.cmp("gt",p,b.const(HALF,"u64")))
    target = b.op("select",[above_half,b.const(5,"u64"),b.const(4,"u64")],"u64")
    swap = b.all(b.cmp("ge",parent,b.const(4,"u64")),b.cmp("ne",parent,target))
    flag = b.op("select",[swap,b.const(1,"u64"),b.const(0,"u64")],"u64")
    copy = common+[("i","usize"),("swaps","u64"),("swap","bool"),("flag","u64"),("k","usize")]
    b.jump("copy_q",vals(c,common)+[c["i"],b.add(c["swaps"],flag),swap,flag,b.const(0)])
    c = b.block("copy_q",copy)
    b.branch(b.cmp("lt",c["k"],b.const(6)),"copy_word",vals(c,copy),"out_argmax_init",vals(c,common)+[c["i"],c["swaps"],c["flag"]])
    c = b.block("copy_word",copy)
    at = b.op("select",[b.all(c["swap"],b.cmp("eq",c["k"],b.const(4))),b.const(5),
                       b.op("select",[b.all(c["swap"],b.cmp("eq",c["k"],b.const(5))),b.const(4),c["k"]],"usize")],"usize")
    word = b.load(c["g"],b.add(row(c["i"]),b.mul(at,b.const(8))))
    store(c["out"],b.add(outrow(c["i"]),b.mul(c["k"],b.const(8))),word)
    b.jump("copy_q",vals(c,common)+[c["i"],c["swaps"],c["swap"],c["flag"],b.add(c["k"],b.const(1))])
    c = b.block("out_argmax_init",work+[("flag","u64")])
    store(c["out"],b.add(outrow(c["i"]),b.const(56)),c["flag"])
    outarg = work+[("mask","u64"),("j","usize"),("best","u64"),("action","u64")]
    b.jump("out_argmax",vals(c,work)+[b.load(c["g"],row(c["i"]),56),b.const(1),b.const(SIGN,"u64"),b.const(0,"u64")])
    c = b.block("out_argmax",outarg)
    b.branch(b.cmp("lt",c["j"],b.const(6)),"out_argmax_one",vals(c,outarg),"next_row",vals(c,work)+[c["action"]])
    c = b.block("out_argmax_one",outarg)
    key = order_key(b.load(c["out"],b.add(outrow(c["i"]),b.mul(c["j"],b.const(8)))))
    bit = b.binary("bit.and",b.binary("int.shr.checked",c["mask"],b.cast(c["j"],"u64")),b.const(1,"u64"))
    replace = b.all(b.cmp("eq",bit,b.const(1,"u64")),b.cmp("gt",key,c["best"]))
    best = b.op("select",[replace,key,c["best"]],"u64")
    action = b.op("select",[replace,b.cast(c["j"],"u64"),c["action"]],"u64")
    b.jump("out_argmax",vals(c,work)+[c["mask"],b.add(c["j"],b.const(1)),best,action])
    c = b.block("next_row",work+[("action","u64")])
    store(c["out"],b.add(outrow(c["i"]),b.const(48)),c["action"])
    b.jump("rows",vals(c,common)+[b.add(c["i"],b.const(1)),c["swaps"]])
    c = b.block("finish",[("out","mutbuf"),("swaps","u64")])
    store(c["out"],b.const(32),c["swaps"])
    store(c["out"],b.const(56),b.const(1,"u64"))
    b.ret(b.const(0,"u32"));b.end()
    return "\n".join(b.lines)+"\n"
