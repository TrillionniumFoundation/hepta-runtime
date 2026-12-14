# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Emit original Core resource operations with explicit lexical cleanup."""
from collections import OrderedDict
import json

NONE=(1<<64)-1
WORD=lambda s:int.from_bytes(s.encode(),"little")
CONSTANTS=dict(ERROR_MAGIC=WORD("HSPERR01"),HSRO=WORD("HSRO0001"),HSRQ=WORD("HSRQ0001"),
    SMADIN=WORD("SMADIN01"),SMAD=WORD("SMADOUT1"),SMAPIN=WORD("SMAPIN01"),SMAP=WORD("SMAPOUT1"),
    SMQIN=WORD("SMQIN001"),SMQ=WORD("SMQOUT01"),HSMC=WORD("HSMC0001"),HSMI=WORD("HSMI0001"),
    PACKET=WORD("HSRP0001"),NONE=NONE,TEXT_OFFSET=64,TEXT_BYTES=72,ADMISSION_BYTES=80,
    SOURCE_COUNT=88,NAME_COUNT=96,MAPPING_COUNT=104,QUERY_BYTES=112,PACKET_BYTES=120,
    CURSOR=128,REQUEST_AT=144,ADMISSION_AT=152,MAPPINGS_AT=160,QUERY_AT=168,
    CONTENT_AT=184,CONTENT_BYTES=192,CONTENT_LINES=200,CONTENT_UNITS=208)
RESOURCE_NAMES=("pipeline","with_admission","with_mappings","with_query","with_packet","with_content")
PARAMS={
 "pipeline":(("s","readbuf"),("o","mutbuf"),("w","mutbuf")),
 "with_admission":(("s","readbuf"),("o","mutbuf"),("w","mutbuf"),("r","readbuf")),
 "with_mappings":(("s","readbuf"),("o","mutbuf"),("w","mutbuf"),("r","readbuf"),("a","readbuf")),
 "with_query":(("s","readbuf"),("o","mutbuf"),("w","mutbuf"),("r","readbuf"),("a","readbuf"),("m","readbuf")),
 "with_packet":(("s","readbuf"),("o","mutbuf"),("w","mutbuf"),("r","readbuf"),("a","readbuf"),("m","readbuf"),("q","readbuf")),
 "with_content":(("a","readbuf"),("p","mutbuf"),("w","mutbuf"),("index","u64"))
}
def require(ok,message):
    if not ok:raise AssertionError(message)

class Value:
    def __init__(self,name,typ):self.name,self.typ=name,typ

class ResourceFunction:
    """Every edge forwards all live owners and their loans together."""
    def __init__(self,name,names,signatures):
        self.logical,self.names,self.signatures=name,names,signatures
        self.next_value=0;self.blocks=[];self.allocations=0
        env=OrderedDict((n,self.fresh(t)) for n,t in PARAMS[name])
        self.params=list(env.values())
        self.block={"name":"b0","params":list(env.values()),"lines":[],"term":None,
                    "env":env,"owners":[],"loans":OrderedDict()}
        self.blocks.append(self.block)
    def fresh(self,typ):
        value=Value("v"+str(self.next_value),typ);self.next_value+=1;return value
    @property
    def env(self):return self.block["env"]
    def v(self,name):return self.env[name]
    def val(self,typ,op,args=(),attrs=None):
        value=self.fresh(typ)
        self.block["lines"].append("  "+value.name+":"+typ+" = "+op+"("+",".join(x.name for x in args)+")"+
            (" "+json.dumps(attrs,separators=(",",":")) if attrs is not None else ""))
        return value
    def effect(self,op,args):
        self.block["lines"].append("  _ = "+op+"("+",".join(x.name for x in args)+")")
    def const(self,value,typ="u64"):return self.val(typ,"const",attrs={"value":value})
    def cast(self,value,typ):
        return value if value.typ==typ else self.val(typ,"int.cast",[value],{"mode":"wrap"})
    def load(self,name,offset):
        return self.val("u64","buffer.load.u64.le",[self.v(name),self.const(offset,"usize")])
    def store(self,name,offset,value):
        if isinstance(value,int):value=self.const(value)
        self.effect("buffer.store.u64.le",[self.v(name),self.const(offset,"usize"),self.cast(value,"u64")])
    def arithmetic(self,opcode,left,right):
        if isinstance(left,int):left=self.const(left)
        if isinstance(right,int):right=self.const(right)
        return self.val("u64","int."+opcode+".wrap",[self.cast(left,"u64"),self.cast(right,"u64")])
    def compare(self,opcode,left,right):
        if isinstance(right,int):right=self.const(right,left.typ)
        return self.val("bool","compare."+opcode,[left,right])
    def call(self,name,args):
        expected,result=self.signatures[name]
        require(len(args)==len(expected),("call arity",name))
        values=[]
        for value,typ in zip(args,expected):
            if value.typ!=typ:
                require(value.typ in ("u64","u32","usize","u8") and typ in ("u64","u32","usize","u8"),
                        ("call view type",name,value.typ,typ))
                value=self.cast(value,typ)
            values.append(value)
        return self.val(result,"call",values,{"function":self.names[name]})
    def args(self,*names):return [self.v(n) for n in names]
    def target(self):
        env=OrderedDict((k,self.fresh(v.typ)) for k,v in self.env.items())
        require(len(env)<=16,("original block parameter bound",self.logical,len(env),list(env)))
        block={"name":"b"+str(len(self.blocks)),"params":list(env.values()),"lines":[],"term":None,
            "env":env,"owners":list(self.block["owners"]),"loans":OrderedDict(self.block["loans"])}
        self.blocks.append(block);return block
    def edge(self,target):
        require(list(self.env)==list(target["env"]),("edge state differs",self.logical))
        return target["name"]+"("+",".join(v.name for v in self.env.values())+")"
    def jump(self,target):
        require(self.block["term"] is None,"duplicate terminator")
        self.block["term"]="  jump "+self.edge(target)
    def fork(self,condition):
        yes=self.target();no=self.target()
        require(self.block["term"] is None,"duplicate terminator")
        self.block["term"]="  branch "+condition.name+" "+self.edge(yes)+" "+self.edge(no)
        return yes,no
    def use(self,block):self.block=block
    def ret(self,result):
        require(not self.block["owners"] and not self.block["loans"],("return leaks owned state",self.logical))
        require(self.block["term"] is None,"duplicate terminator")
        self.block["term"]="  ret("+self.cast(result,"u32").name+")"
    def end(self,name):
        require(name in self.block["loans"],("not a local loan",name))
        self.effect("loan.end",[self.v(name)]);del self.block["loans"][name];del self.env[name]
    def drop(self,name):
        require(name in self.block["owners"] and name not in self.block["loans"].values(),("drop with loan",name))
        self.effect("owner.drop",[self.v(name)]);self.block["owners"].remove(name);del self.env[name]
    def cleanup(self):
        for name in list(self.block["loans"])[::-1]:self.end(name)
        for name in list(self.block["owners"])[::-1]:self.drop(name)
    def finish(self,result):
        self.cleanup();self.ret(result)
    def borrow(self,owner,name,mutable):
        require(owner in self.block["owners"],("unknown owner",owner))
        value=self.val("mutbuf" if mutable else "readbuf","borrow.mut" if mutable else "borrow.read",[self.v(owner)])
        self.env[name]=value;self.block["loans"][name]=owner
    def failure(self,phase,code,field=NONE):
        return self.call("fail",[self.v("w"),self.const(phase),self.const(code),self.const(NONE),self.const(field),self.const(NONE)])
    def allocate(self,name,size):
        self.allocations+=1
        if isinstance(size,int):size=self.const(size,"usize")
        size=self.cast(size,"usize")
        owner=self.fresh("buffer");ok=self.fresh("bool")
        self.block["lines"].append("  "+owner.name+":buffer,"+ok.name+":bool = buffer.try_new("+size.name+")")
        self.env[name]=owner;self.block["owners"].append(name)
        good,bad=self.fork(ok)
        self.use(bad);self.finish(self.failure(15,1,self.allocations))
        self.use(good)
    def guard(self,result):
        require("_status" not in self.env,"nested live status")
        self.env["_status"]=result
        good,bad=self.fork(self.compare("eq",result,0))
        self.use(bad);self.finish(self.v("_status"))
        self.use(good);del self.env["_status"]
    def release(self,loan,owner):self.end(loan);self.drop(owner)
    def text(self):
        require(all(b["term"] is not None for b in self.blocks),("unterminated block",self.logical))
        params=",".join(v.name+":"+v.typ for v in self.params)
        rows=["fn "+self.names[self.logical]+"("+params+") -> (u32) effects(alloc,read,write,trap) entry(b0)"]
        for block in self.blocks:
            rows.append("block "+block["name"]+"("+",".join(v.name+":"+v.typ for v in block["params"])+")")
            rows.extend(block["lines"]);rows.append(block["term"])
        rows.append("end")
        return "\n".join(rows)+"\n"
