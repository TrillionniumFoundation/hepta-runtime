"""Generate integer-only HIA for an already bound policy support DAG.

No compiler, model, fixture, or native invocation occurs during import.
"""
from hia_builder import Builder

TARGET = "hia_support_edit_reach_v1"
MAGIC = int.from_bytes(b"HWSPRCH1", "little")
OUT_MAGIC = int.from_bytes(b"HWSPRCO1", "little")
MAX_N = 4096
MAX_E = 16384
NONE = (1 << 64) - 1


def source_text():
    b = Builder()
    b.lines[0] = "hia-asm.v1 hepta.hia.program.v9 support_edit_reach_v1"
    store = lambda out, at, value: b.op("buffer.store.u64.le", [out, at, value])
    node_at = lambda i: b.add(b.const(64), b.mul(i, b.const(24)))
    reach_at = lambda i: b.add(b.const(64), b.mul(i, b.const(8)))
    spec = [("g", "readbuf"), ("out", "mutbuf")]
    c = b.fn(TARGET, spec, ["read", "write", "trap"])
    c["glen"] = b.op("buffer.len", [c["g"]], "usize")
    c["olen"] = b.op("buffer.len", [c["out"]], "usize")
    c = b.guard(b.cmp("ge", c["glen"], b.const(64)), 1, c)
    for key, off in (("magic",0),("version",8),("nw",16),("ew",24),
                     ("rw",32),("ns",40),("es",48),("reserved",56)):
        c[key] = b.load(c["g"], b.const(off))
    checks = [b.cmp("eq", c[key], b.const(value,"u64")) for key,value in
              (("magic",MAGIC),("version",1),("ns",24),("es",8),("reserved",0))]
    c = b.guard(b.all(*checks), 2, c)
    c = b.guard(b.all(b.cmp("ge",c["nw"],b.const(1,"u64")),
                          b.cmp("le",c["nw"],b.const(MAX_N,"u64")),
                          b.cmp("le",c["ew"],b.const(MAX_E,"u64")),
                          b.cmp("lt",c["rw"],c["nw"])), 3, c)
    for key, word in (("n","nw"),("e","ew"),("root","rw")):
        c[key] = b.cast(c[word],"usize")
    c["ebase"] = b.add(b.const(64),b.mul(c["n"],b.const(24)))
    expected_g = b.add(c["ebase"],b.mul(c["e"],b.const(8)))
    expected_o = b.add(b.const(64),b.mul(c["n"],b.const(8)))
    c = b.guard(b.all(b.cmp("eq",c["glen"],expected_g),
                          b.cmp("eq",c["olen"],expected_o)), 1, c)
    common = spec + [("n","usize"),("e","usize"),("root","usize"),("ebase","usize")]
    node = common + [("i","usize"),("prev","usize")]
    b.jump("nodes",[c[k] for k,_ in common]+[b.const(0),b.const(0)])
    c = b.block("nodes",node)
    b.branch(b.cmp("lt",c["i"],c["n"]),"node",list(c.values()),
             "validated",[c[k] for k,_ in common]+[c["prev"]])
    c = b.block("node",node)
    at = node_at(c["i"])
    for key,off in (("start_word",0),("end_word",8),("changed",16)):
        c[key] = b.load(c["g"],at,off)
    c = b.guard(b.all(b.cmp("eq",c["start_word"],b.cast(c["prev"],"u64")),
                          b.cmp("ge",c["end_word"],c["start_word"]),
                          b.cmp("le",c["end_word"],b.cast(c["e"],"u64")),
                          b.cmp("le",c["changed"],b.const(1,"u64"))),4,c)
    c["end"] = b.cast(c["end_word"],"usize")
    edge = common + [("i","usize"),("end","usize"),("j","usize")]
    b.jump("edges",[c[k] for k,_ in edge[:-1]]+[c["prev"]])
    c = b.block("edges",edge)
    b.branch(b.cmp("lt",c["j"],c["end"]),"edge",list(c.values()),
             "next_node",[c[k] for k,_ in common]+[c["i"],c["end"]])
    c = b.block("edge",edge)
    child = b.load(c["g"],b.add(c["ebase"],b.mul(c["j"],b.const(8))))
    c = b.guard(b.all(b.cmp("gt",child,b.cast(c["i"],"u64")),
                          b.cmp("lt",child,b.cast(c["n"],"u64"))),5,c)
    b.jump("edges",[c[k] for k,_ in edge[:-1]]+[b.add(c["j"],b.const(1))])
    c = b.block("next_node",node)
    b.jump("nodes",[c[k] for k,_ in common]+[b.add(c["i"],b.const(1)),c["prev"]])
    c = b.block("validated",common+[("prev","usize")])
    c = b.guard(b.cmp("eq",c["prev"],c["e"]),4,c)
    # All input and graph validation precedes the first store.
    for off,val in ((0,OUT_MAGIC),(8,1),(32,0),(40,0),(48,NONE),(56,0)):
        store(c["out"],b.const(off),b.const(val,"u64"))
    store(c["out"],b.const(16),b.cast(c["n"],"u64"))
    store(c["out"],b.const(24),b.cast(c["root"],"u64"))
    zero = common+[("i","usize")]
    b.jump("zero",[c[k] for k,_ in common]+[b.const(0)])
    c = b.block("zero",zero)
    b.branch(b.cmp("lt",c["i"],c["n"]),"zero_one",list(c.values()),
             "seed",[c[k] for k,_ in common])
    c = b.block("zero_one",zero)
    store(c["out"],reach_at(c["i"]),b.const(0,"u64"))
    b.jump("zero",[c[k] for k,_ in common]+[b.add(c["i"],b.const(1))])
    c = b.block("seed",common)
    store(c["out"],reach_at(c["root"]),b.const(1,"u64"))
    run = common+[("i","usize"),("count","u64"),("hits","u64"),("first","u64")]
    b.jump("walk",[c[k] for k,_ in common]+[b.const(0),b.const(0,"u64"),
                                             b.const(0,"u64"),b.const(NONE,"u64")])
    c = b.block("walk",run)
    b.branch(b.cmp("lt",c["i"],c["n"]),"check",list(c.values()),
             "finish",[c["out"],c["count"],c["hits"],c["first"]])
    c = b.block("check",run)
    reached = b.load(c["out"],reach_at(c["i"]))
    b.branch(b.cmp("eq",reached,b.const(1,"u64")),"reached",list(c.values()),
             "next",list(c.values()))
    c = b.block("reached",run)
    at = node_at(c["i"])
    start,end,changed = (b.load(c["g"],at,off) for off in (0,8,16))
    count = b.add(c["count"],b.const(1,"u64"))
    hits = b.add(c["hits"],changed)
    is_first = b.all(b.cmp("eq",c["first"],b.const(NONE,"u64")),
                     b.cmp("eq",changed,b.const(1,"u64")))
    first = b.op("select",[is_first,b.cast(c["i"],"u64"),c["first"]],"u64")
    prop = run+[("j","usize"),("end","usize")]
    b.jump("propagate",[c[k] for k,_ in common]+[c["i"],count,hits,first,
                           b.cast(start,"usize"),b.cast(end,"usize")])
    c = b.block("propagate",prop)
    b.branch(b.cmp("lt",c["j"],c["end"]),"child",list(c.values()),
             "next",[c[k] for k,_ in run])
    c = b.block("child",prop)
    child = b.load(c["g"],b.add(c["ebase"],b.mul(c["j"],b.const(8))))
    store(c["out"],reach_at(b.cast(child,"usize")),b.const(1,"u64"))
    b.jump("propagate",[c[k] for k,_ in run]+[b.add(c["j"],b.const(1)),c["end"]])
    c = b.block("next",run)
    b.jump("walk",[c[k] for k,_ in common]+[b.add(c["i"],b.const(1)),
                   c["count"],c["hits"],c["first"]])
    c = b.block("finish",[("out","mutbuf"),("count","u64"),("hits","u64"),("first","u64")])
    for off,key in ((32,"count"),(40,"hits"),(48,"first")):
        store(c["out"],b.const(off),c[key])
    store(c["out"],b.const(56),b.const(1,"u64"))
    b.ret(b.const(0,"u32"))
    b.end()
    return "\n".join(b.lines)+"\n"
