"""Generate a new BF16 literal-word scatter/undo HIA source; never compile/run it.
Uses the unchanged existing assembly text builder and already-used byte/integer
opcodes. This new ABI still requires its own compiler/native qualification.
"""
from hia_builder import Builder

MAGIC = int.from_bytes(b"HB16SC01", "little")
HEADER = 128
MAX_WORDS = 32768
MAX_MODEL_WORDS = 1 << 31
EXPORT = "hia_bf16_scatter_undo_v1"

def selected(b, condition, yes, no):
    return b.op("select", [condition, yes, no], yes.typ)

def helper_words(b):
    c=b.fn("bf16_load_word",[("data","readbuf"),("at","usize")],["read","trap"])
    lo=b.cast(b.op("buffer.load",[c["data"],c["at"]],"u8"),"u32")
    hi=b.cast(b.op("buffer.load",[c["data"],b.add(c["at"],b.const(1))],"u8"),"u32")
    hi=b.binary("int.shl.checked",hi,b.const(8,"u32"))
    b.ret(b.binary("bit.or",lo,hi));b.end()
    c=b.fn("bf16_store_word",[("data","mutbuf"),("at","usize"),("word","u32")],["write","trap"])
    for i in range(2):
        value=c["word"] if i==0 else b.binary("int.shr.checked",c["word"],b.const(8,"u32"))
        b.op("buffer.store",[c["data"],b.add(c["at"],b.const(i)),b.cast(value,"u8")])
    b.ret(b.const(0,"u32"));b.end()
    c=b.fn("bf16_store_record",[("data","mutbuf"),("at","usize"),("word","u64")],["write","trap"])
    # Byte stores deliberately support an undo section at any two-byte offset.
    for i in range(8):
        value=c["word"] if i==0 else b.binary("int.shr.checked",c["word"],b.const(8*i,"u64"))
        b.op("buffer.store",[c["data"],b.add(c["at"],b.const(i)),b.cast(value,"u8")])
    b.ret(b.const(0,"u32"));b.end()

def record_fields(b,c):
    offset=b.add(b.const(HEADER),b.mul(c["row"],b.const(8)))
    c["record"]=b.load(c["packet"],offset)
    c["index"]=b.binary("bit.and",c["record"],b.const(0xffffffff,"u64"))
    c["expected"]=b.binary("bit.and",b.binary("int.shr.checked",c["record"],b.const(32,"u64")),b.const(65535,"u64"))
    c["replacement"]=b.binary("int.shr.checked",c["record"],b.const(48,"u64"))
    return c

def generate():
    b=Builder()
    b.lines[0]="hia-asm.v1 hepta.hia.program.v9 bf16_sparse_scatter_undo_v1"
    helper_words(b)
    c=b.fn(EXPORT,[("packet","readbuf"),("output","mutbuf")],["read","write","trap"])
    c["in_size"]=b.op("buffer.len",[c["packet"]],"usize")
    c["out_size"]=b.op("buffer.len",[c["output"]],"usize")
    c=b.guard(b.cmp("ge",c["in_size"],b.const(HEADER)),1,c)
    for i,name in enumerate(["magic","version","words","count","global_start","model_words","direction","reserved"]):
        c[name]=b.load(c["packet"],b.const(i*8))
    c=b.guard(b.all(b.cmp("eq",c["magic"],b.const(MAGIC,"u64")),
        b.cmp("eq",c["version"],b.const(1,"u64")),
        b.cmp("le",c["direction"],b.const(1,"u64")),
        b.cmp("eq",c["reserved"],b.const(0,"u64"))),2,c)
    c=b.guard(b.all(b.cmp("ge",c["words"],b.const(1,"u64")),
        b.cmp("le",c["words"],b.const(MAX_WORDS,"u64")),
        b.cmp("ge",c["count"],b.const(1,"u64")),
        b.cmp("le",c["count"],c["words"]),
        b.cmp("ge",c["model_words"],b.const(1,"u64")),
        b.cmp("le",c["model_words"],b.const(MAX_MODEL_WORDS,"u64")),
        b.cmp("le",c["global_start"],c["model_words"])),3,c)
    c=b.guard(b.cmp("le",b.add(c["global_start"],c["words"]),c["model_words"]),3,c)
    c["n"]=b.cast(c["words"],"usize")
    c["k"]=b.cast(c["count"],"usize")
    c["data_start"]=b.add(b.const(HEADER),b.mul(c["k"],b.const(8)))
    c["data_bytes"]=b.mul(c["n"],b.const(2))
    c=b.guard(b.all(
        b.cmp("eq",c["in_size"],b.add(c["data_start"],c["data_bytes"])),
        b.cmp("eq",c["out_size"],b.add(c["data_bytes"],b.mul(c["k"],b.const(8))))),1,c)
    base=list(c)
    base_spec=[(key,c[key].typ) for key in base]
    validate_spec=base_spec+[("row","usize"),("previous","u64")]
    b.jump("validate",[c[key] for key in base]+[b.const(0),b.const(0,"u64")])
    c=b.block("validate",validate_spec)
    b.branch(b.cmp("lt",c["row"],c["k"]),"check",list(c.values()),"validated",[c[key] for key in base])
    c=b.block("check",validate_spec);c=record_fields(b,c)
    c=b.guard(b.cmp("lt",c["index"],c["words"]),3,c)
    c=b.guard(b.any(b.cmp("eq",c["row"],b.const(0)),b.cmp("gt",c["index"],c["previous"])),6,c)
    c=b.guard(b.cmp("ne",c["expected"],c["replacement"]),7,c)
    conditions=[]
    for key in ["expected","replacement"]:
        masked=b.binary("bit.and",c[key],b.const(0x7f80,"u64"))
        conditions.append(b.cmp("ne",masked,b.const(0x7f80,"u64")))
    c=b.guard(b.all(*conditions),5,c)
    at=b.add(c["data_start"],b.mul(b.cast(c["index"],"usize"),b.const(2)))
    actual=b.cast(b.call("bf16_load_word",[c["packet"],at]),"u64")
    c=b.guard(b.cmp("eq",actual,c["expected"]),4,c)
    b.jump("validate",[c[key] for key in base]+[b.add(c["row"],b.const(1)),c["index"]])
    c=b.block("validated",base_spec)
    copy_spec=base_spec+[("byte","usize")]
    b.jump("copy",[c[key] for key in base]+[b.const(0)])
    c=b.block("copy",copy_spec)
    b.branch(b.cmp("lt",c["byte"],c["data_bytes"]),"copy_byte",list(c.values()),"copied",[c[key] for key in base])
    c=b.block("copy_byte",copy_spec)
    value=b.op("buffer.load",[c["packet"],b.add(c["data_start"],c["byte"])],"u8")
    b.op("buffer.store",[c["output"],c["byte"],value])
    b.jump("copy",[c[key] for key in base]+[b.add(c["byte"],b.const(1))])
    c=b.block("copied",base_spec)
    edit_spec=base_spec+[("row","usize")]
    b.jump("edit",[c[key] for key in base]+[b.const(0)])
    c=b.block("edit",edit_spec)
    b.branch(b.cmp("lt",c["row"],c["k"]),"scatter",list(c.values()),"success",[])
    c=b.block("scatter",edit_spec);c=record_fields(b,c)
    at=b.mul(b.cast(c["index"],"usize"),b.const(2))
    b.call("bf16_store_word",[c["output"],at,b.cast(c["replacement"],"u32")])
    undo=b.binary("bit.or",c["index"],b.binary("int.shl.checked",c["replacement"],b.const(32,"u64")))
    undo=b.binary("bit.or",undo,b.binary("int.shl.checked",c["expected"],b.const(48,"u64")))
    undo_at=b.add(c["data_bytes"],b.mul(c["row"],b.const(8)))
    b.call("bf16_store_record",[c["output"],undo_at,undo])
    b.jump("edit",[c[key] for key in base]+[b.add(c["row"],b.const(1))])
    b.block("success",[]);b.ret(b.const(0,"u32"));b.end()
    return "\n".join(b.lines)+"\n"

if __name__=="__main__":
    import argparse
    from pathlib import Path
    parser=argparse.ArgumentParser()
    parser.add_argument("--output",required=True)
    args=parser.parse_args()
    with Path(args.output).open("x") as f:f.write(generate())

