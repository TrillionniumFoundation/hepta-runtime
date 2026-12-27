"""Deterministic source emitter for the fixed-width HIA native program."""
from pathlib import Path
import math
OUT=[]
Q=2**29
S=2**26
R=.625*(1-2.**-36)
U=math.sqrt((R*R-2*.025**2)/(3+2*.8**2))
STEPS=[0]+[math.floor(R*math.sqrt(j/5)*S)-1 for j in (1,2,3,5,4)]
SHELL=[(0,0,4),(4,0,0),(2,0,3),(3,0,2),(3,2,0),(1,1,3),(2,1,2),(2,2,1),(3,1,1),(5,0,1)]


class H:
    def __init__(self,name,args,trap=False):
        self.body=[]
        self.constants={}
        self.ids=0
        sig=",".join(j+":i64" for j in args.split())
        OUT.append(f"fn {name}({sig}) -> (i64) effects({'trap' if trap else ''}) entry(entry)")
        OUT.append("block entry("+sig+")")

    def op(self,name,*args,flag=False,extra=""):
        self.ids+=1
        id="v"+str(self.ids)
        inputs=[self.const(v) if isinstance(v,int) else v for v in args]
        self.body.append("  "+id+":"+("bool" if flag else "i64")+" = "+name+"("+",".join(inputs)+")"+extra)
        return id

    def const(self,n):
        if n not in self.constants:
            self.constants[n]=self.op("const",extra=' {"value":'+str(n)+'}')
        return self.constants[n]

    def comp(self,name,a,b):
        return self.op("compare."+name,a,b,flag=True)

    def choose(self,flag,x,y):
        return self.op("select",flag,x,y)

    def both(self,*flags):
        r=flags[0]
        for flag in flags[1:]:
            r=self.op("bool.and",r,flag,flag=True)
        return r

    def inside(self,x,a,b):
        return self.both(self.comp("ge",x,a),self.comp("le",x,b))

    def add(self,x,y):
        return self.op("int.add.wrap",x,y)

    def sub(self,x,y):
        return self.op("int.sub.wrap",x,y)

    def mul(self,x,y):
        return self.op("int.mul.wrap",x,y)

    def div(self,x,y):
        return self.op("int.div.checked",x,y)

    def max(self,x,y):
        return self.choose(self.comp("gt",x,y),x,y)

    def min(self,x,y):
        return self.choose(self.comp("lt",x,y),x,y)

    def curve(self,v):
        return self.op("call",v,extra=' {"function":"curve"}')

    def end(self,value):
        OUT.extend(self.body)
        OUT.extend(["  ret("+value+")","end"])


def risk():
    h=H("wsp_atom","a b c wrong fee knot acc",True)
    valid=h.both(*(h.inside(k,0,Q) for k in ("a","b","c","fee","knot")),
                 h.inside("wrong",0,1),h.inside("acc",0,3*Q*Q))
    mass=h.div(h.mul(h.div(h.mul("a","b"),Q),"c"),Q)
    loss=h.max(0,h.sub(h.add("fee",h.mul("wrong",2*Q)),"knot"))
    result=h.add("acc",h.mul(mass,loss))
    h.end(h.choose(h.both(valid,h.inside(result,0,3*Q*Q)),result,-1))

    h=H("wsp_cap","num knot",True)
    ok=h.both(h.inside("num",0,3*Q*Q),h.inside("knot",0,Q))
    den=h.choose(ok,h.sub(2*Q,"knot"),Q)
    h.end(h.choose(ok,h.min(Q,h.div("num",den)),-1))

    def split(h):
        a=h.div("pair",Q+1)
        b=h.sub("pair",h.mul(a,Q+1))
        return a,b,h.inside("pair",0,Q*(Q+2))
    h=H("wsp_reduce","pair cap label",True)
    lo,hi,valid=split(h)
    ok=h.both(valid,h.inside("cap",0,Q),h.inside("label",0,1))
    zero=h.comp("eq","label",0)
    a=h.choose(zero,lo,h.max(lo,h.sub(Q,"cap")))
    b=h.choose(zero,h.min(hi,"cap"),hi)
    h.end(h.choose(ok,h.add(h.mul(a,Q+1),b),-1))

    h=H("wsp_prob","pair p",True)
    lo,hi,valid=split(h)
    ok=h.both(valid,h.comp("le",lo,hi),h.inside("p",0,Q))
    a=h.comp("eq",lo,0)
    b=h.comp("eq",hi,Q)
    full=h.both(a,b)
    chosen=h.max(lo,h.min(hi,"p"))
    clipped=h.choose(a,0,h.choose(b,Q,chosen))
    result=h.choose(full,h.choose(h.comp("gt","p",Q//2),Q,0),clipped)
    h.end(h.choose(ok,result,-1))

    h=H("wsp_live","pair cap label count",True)
    lo,hi,valid=split(h)
    ok=h.both(valid,h.inside("label",0,1),h.inside("cap",0,Q),h.inside("count",1,27))
    best=h.choose(h.comp("eq","label",0),hi,h.sub(Q,lo))
    bound=h.add(best,h.add(h.mul("count",16),8))
    h.end(h.choose(h.both(ok,h.comp("le","cap",bound)),1,0))


def selection():
    h=H("curve","v",True)
    x=h.choose(h.inside("v",0,3*S),"v",0)
    e=S
    for k in range(16,0,-1):
        e=h.add(S,h.div(h.mul(x,e),k*S))
    h.end(h.div(h.mul(S,h.sub(e,S)),h.add(e,S)))

    def start(h):
        ok=h.both(h.inside("left",-2*S,2*S),h.inside("right",-2*S,2*S),
                  h.inside("z",-2*S,2*S),h.inside("n",1,5))
        flip=h.comp("gt","right","left")
        a=h.choose(flip,"right","left")
        b=h.choose(flip,"left","right")
        return ok,flip,a,b

    h=H("wsp_pick","left right z n",True)
    valid,flip,a,b=start(h)
    curve=[h.curve(h.add("z",v)) for v in STEPS[:5]]
    answer=0
    for i,j,k in reversed(SHELL):
        peak=h.max(h.sub(a,STEPS[i]),h.max(0,h.sub(b,STEPS[j])))
        n=sum(v!=0 for v in (i,j,k))
        match=h.both(h.comp("ge","n",n),h.comp("ge",curve[k],h.add(peak,S>>17)))
        code=25*i+5*j+k
        answer=h.choose(match,h.choose(flip,128+code,code),answer)
    h.end(h.choose(valid,answer,0))

    h=H("wsp_best","magnitude slot previous")
    ok=h.both(h.inside("magnitude",0,S),h.inside("slot",0,47),h.inside("previous",0,S*64+48))
    score=h.add(h.mul("magnitude",64),h.sub(48,"slot"))
    h.end(h.choose(ok,h.max(score,"previous"),-1))

    h=H("wsp_more","left right z n h1 h2",True)
    valid,flip,a,b=start(h)
    ok=h.both(valid,h.comp("eq","n",5),h.inside("h1",0,S),h.inside("h2",0,S))
    raised=h.add("z",math.floor(U*S)-1)
    extra=h.div(h.mul(h.add("h1","h2"),math.floor(.8*U*S)-1),S)
    current=h.curve(h.add(raised,extra))
    peak=h.max(h.sub(a,math.floor((U+.025)*S)-1),h.max(0,h.sub(b,math.floor((U-.025)*S)-1)))
    matched=h.both(ok,h.comp("ge",current,h.add(peak,S>>17)))
    h.end(h.choose(matched,h.choose(flip,384,256),0))

    h=H("wsp_verify","words budget target got margin bound")
    ok=h.both(h.inside("budget",1,5),h.inside("words",1,"budget"),h.inside("target",4,5),
              h.comp("eq","target","got"),h.inside("margin",S>>17,16*S),h.comp("eq","bound",1))
    h.end(h.choose(ok,1,0))


def generate():
    OUT.clear()
    names="wsp_atom,wsp_cap,wsp_reduce,wsp_prob,wsp_live,wsp_pick,wsp_best,wsp_more,wsp_verify,wsp_decide"
    OUT.extend(["hia-asm.v1 hepta.hia.program.v8 frozen_readouts","exports("+names+")"])
    risk()
    selection()
    source=Path(__file__).resolve().parent.parent/"sparse_runtime"/"solver.hia"
    previous=source.read_text().split("fn wsp_decide",1)[1].split("\nend",1)[0]
    OUT.append("fn wsp_decide"+previous+"\nend")
    return ("\n".join(OUT)+"\n").encode()


if __name__=="__main__":
    Path(__file__).with_name("dispatch.hia").write_bytes(generate())
