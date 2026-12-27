"""Generate a two-pass fixed-layout F64 parameter transaction in primitive HIA."""
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parent
NAME="wsp_f64_147_transaction"
class Block:
    def __init__(self,name,offset=False):
        self.name=name
        self.params=[{"name":self.v(n),"type":t} for n,t in [("artifact","mutbuf"),("expected","readbuf"),("replacement","readbuf")]]
        if offset:self.params.append({"name":self.v("offset"),"type":"usize"})
        self.ops=[];self.term=None
    def v(self,n):return self.name+"_"+n
    def op(self,code,args,name=None,typ="usize",attrs=None):
        out=[] if name is None else [{"name":self.v(name),"type":typ}]
        self.ops.append({"op":code,"args":args,"out":out,"attrs":attrs or {}})
        return None if name is None else self.v(name)
    def c(self,name,value,typ="usize"):return self.op("const",[],name,typ,{"value":value})
    def edge(self,target,offset=None):
        args=[self.v(n) for n in ["artifact","expected","replacement"]]
        if offset is not None:args.append(offset)
        return {"target":target,"args":args}
    def branch(self,condition,yes,no):self.term={"op":"branch","cond":condition,"then":yes,"else":no}
    def result(self,code):
        status=self.c("status",code,"u32");self.term={"op":"ret","values":[status]}
    def doc(self):return {"id":self.name,"params":self.params,"ops":self.ops,"term":self.term}
def emit():
    blocks=[]
    b=Block("entry");blocks.append(b)
    full=b.c("full",1656);payload=b.c("payload",1176);zero=b.c("zero",0)
    tests=[]
    for n,expected in [("artifact",full),("expected",payload),("replacement",payload)]:
        size=b.op("buffer.len",[b.v(n)],n+"_len")
        tests.append(b.op("compare.eq",[size,expected],n+"_length_valid","bool"))
    both=b.op("bool.and",tests[:2],"lengths_0","bool")
    valid=b.op("bool.and",[both,tests[2]],"lengths_valid","bool")
    b.branch(valid,b.edge("validate",zero),b.edge("fail_length"))
    b=Block("validate",True);blocks.append(b)
    limit=b.c("limit",1176);zero=b.c("zero",0)
    more=b.op("compare.lt",[b.v("offset"),limit],"more","bool")
    b.branch(more,b.edge("word_gate",b.v("offset")),b.edge("write_loop",zero))
    b=Block("word_gate",True);blocks.append(b)
    mask=b.c("word_mask",7);zero=b.c("zero",0)
    position=b.op("bit.and",[b.v("offset"),mask],"position")
    boundary=b.op("compare.eq",[position,zero],"boundary","bool")
    b.branch(boundary,b.edge("finite",b.v("offset")),b.edge("compare_byte",b.v("offset")))
    b=Block("finite",True);blocks.append(b)
    six=b.c("six",6);seven=b.c("seven",7);hi_mask=b.c("hi_mask",127,"u8");lo_mask=b.c("lo_mask",240,"u8")
    ix6=b.op("int.add.wrap",[b.v("offset"),six],"index6")
    ix7=b.op("int.add.wrap",[b.v("offset"),seven],"index7")
    nonfinite=[]
    for n in ["expected","replacement"]:
        hi=b.op("buffer.load",[b.v(n),ix7],n+"_hi","u8")
        lo=b.op("buffer.load",[b.v(n),ix6],n+"_lo","u8")
        hi=b.op("bit.and",[hi,hi_mask],n+"_exp_hi","u8")
        lo=b.op("bit.and",[lo,lo_mask],n+"_exp_lo","u8")
        h=b.op("compare.eq",[hi,hi_mask],n+"_all_hi","bool")
        l=b.op("compare.eq",[lo,lo_mask],n+"_all_lo","bool")
        nonfinite.append(b.op("bool.and",[h,l],n+"_nonfinite","bool"))
    bad=b.op("bool.or",nonfinite,"any_nonfinite","bool")
    b.branch(bad,b.edge("fail_nonfinite"),b.edge("compare_byte",b.v("offset")))
    b=Block("compare_byte",True);blocks.append(b)
    header=b.c("header",480);one=b.c("one",1)
    index=b.op("int.add.wrap",[b.v("offset"),header],"index")
    actual=b.op("buffer.load",[b.v("artifact"),index],"actual","u8")
    old=b.op("buffer.load",[b.v("expected"),b.v("offset")],"old","u8")
    same=b.op("compare.eq",[actual,old],"same","bool")
    nxt=b.op("int.add.wrap",[b.v("offset"),one],"next")
    b.branch(same,b.edge("validate",nxt),b.edge("fail_mismatch"))
    b=Block("write_loop",True);blocks.append(b)
    limit=b.c("limit",1176)
    more=b.op("compare.lt",[b.v("offset"),limit],"more","bool")
    b.branch(more,b.edge("write_byte",b.v("offset")),b.edge("done"))
    b=Block("write_byte",True);blocks.append(b)
    header=b.c("header",480);one=b.c("one",1)
    index=b.op("int.add.wrap",[b.v("offset"),header],"index")
    new=b.op("buffer.load",[b.v("replacement"),b.v("offset")],"new","u8")
    b.op("buffer.store",[b.v("artifact"),index,new])
    nxt=b.op("int.add.wrap",[b.v("offset"),one],"next")
    b.term={"op":"jump",**b.edge("write_loop",nxt)}
    for name,status in [("fail_length",1),("fail_mismatch",2),("fail_nonfinite",3),("done",0)]:
        b=Block(name);blocks.append(b);b.result(status)
    core={"schema":"hepta.hia.program.v8","module":NAME,"functions":[{
        "name":NAME,"params":blocks[0].params,"returns":["u32"],"effects":["read","write","trap"],
        "entry":"entry","blocks":[b.doc() for b in blocks]}]}
    raw=(json.dumps(core,sort_keys=True,separators=(",",":"))+"\n").encode()
    (ROOT/"PARAMETER_TRANSACTION.core.json").write_bytes(raw)
    contract={"schema":"hepta.wsp.hia-f64-147-memory-contract.v1",
              "symbol":NAME,"foreign_buffer_exports":[[NAME,1656]],
              "abi_arguments":["artifact:pointer","artifact_length:u64","expected_words:pointer","expected_length:u64","replacement_words:pointer","replacement_length:u64"],
              "abi_return":"u64: upper32 borrowed-byte ABI status, lower32 Core result",
              "required_lengths":[1656,1176,1176],"artifact_payload_offset":480,"f64_words":147,
              "core_status":{"0":"success","1":"length","2":"expected-old mismatch","3":"nonfinite expected or replacement"},
              "wrapper_status":{"0":"entered Core","1":"extent","2":"null","3":"address overflow","4":"mutable alias"},
              "format":"147 exact little-endian IEEE-754 binary64 words; no numeric conversion",
              "two_pass":"validate every word and all expected bytes before the first buffer.store; inverse uses the same interface with exchanged expected/replacement",
              "caller_assumptions":["live correctly sized buffers","no concurrent mutation","exclusive artifact access"],
              "not_provided":["safetensors parsing","persistent file transaction","locking","fsync","crash recovery","statistical approval","production adoption"]}
    (ROOT/"CONTRACT.json").write_text(json.dumps(contract,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"blocks":len(blocks),"operations":sum(len(b.ops) for b in blocks),"source_bytes":len(raw)}))
if __name__=="__main__":emit()
