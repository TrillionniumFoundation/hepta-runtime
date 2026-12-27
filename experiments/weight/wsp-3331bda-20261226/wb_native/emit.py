"""Generate integer-only HIA for TR04. Uses the same small writer as reserve_runtime."""
from control import Q,B,T,KEY,UNIT,MONEY,MAX,DELTA,BAD,UNSAFE,HERE,bits
OUT=[]
EXPORTS={}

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

    def end(self,value):
        OUT.extend(self.body)
        OUT.extend(["  ret("+value+")","end"])


    def any(self,*flags):
        a=flags[0]
        for b in flags[1:]:
            a=self.op("bool.or",a,b,flag=True)
        return a

    def absolute(self,x):
        return self.max(x,self.sub(0,x))

    def rem(self,x,y):
        return self.sub(x,self.mul(y,self.div(x,y)))

    def sum(self,values):
        r=0
        for value in values:
            r=self.add(r,value)
        return r

    def call(self,name,*args):
        return self.op("call",*args,extra=' {"function":"wb_'+name+'"}')


def fn(name,args,trap=False):
    EXPORTS["wb_"+name]=len(args.split())
    return H("wb_"+name,args,trap)


def cols(c,n=8):
    return [c+str(i) for i in range(n)]


def bellman():
    p,r=cols("p"),cols("r")
    h=fn("step","high "+" ".join(p+r),True)
    ok=h.both(h.inside("high",0,1),*(h.inside(x,0,Q+1) for x in p),
              *(h.inside(x,0,2*Q) for x in r),h.inside(h.sum(p),Q-8,Q+8))
    score=h.sum([h.mul(x,y) for x,y in zip(p,r)]+[h.mul("high",Q-1)])
    q=h.div(score,Q)
    h.end(h.choose(h.both(ok,h.inside(q,0,2*Q)),q,-1))

    h=fn("sign","a b c d")
    ok=h.both(h.inside("a",0,"b"),h.inside("b",0,2*Q),
              h.inside("c",0,"d"),h.inside("d",0,2*Q))
    result=h.choose(h.comp("gt","c","b"),1,h.choose(h.comp("gt","a","d"),-1,0))
    h.end(h.choose(ok,result,0))


def network():
    slots=cols("p",6)
    h=fn("pre","q x "+" ".join(slots))
    ok=h.both(h.inside("q",0,7),h.inside("x",-8*B,8*B),
              *(h.inside(v,-4*B,4*B) for v in slots))
    selected=[]
    for i in range(3):
        bit=h.op("bit.and","q",1<<(2-i))
        selected.append(h.choose(h.comp("eq",bit,0),slots[2*i],slots[2*i+1]))
    h.end(h.choose(ok,h.sum(["x"]+selected),BAD))

    h=fn("coefficient","s a b")
    ok=h.both(h.any(h.comp("eq","s",1),h.comp("eq","s",-1)),
              h.inside("a",-4*B,4*B),h.inside("b",-4*B,4*B))
    h.end(h.choose(ok,h.mul("s",h.sub("b","a")),BAD))

    c,z=cols("c"),cols("z")
    h=fn("margin"," ".join(c+z))
    ok=h.both(*(h.inside(i,-8*B,8*B) for i in c),*(h.inside(i,-20*B,20*B) for i in z))
    value=h.sum([h.mul(i,h.max(j,0)) for i,j in zip(c,z)])
    h.end(h.choose(ok,value,BAD))


def solver():
    h=fn("bound","c old z total",True)
    ok=h.both(h.inside("c",-8*B,8*B),h.inside("old",-4*B,4*B),
              h.inside("z",-16*B,16*B),h.inside("total",-MONEY,MONEY))
    need=h.add(h.sub(T,"total"),h.mul("c",h.max("z",0)))
    den=h.max(1,h.absolute("c"))
    short=h.comp("gt",need,0)
    diff=h.sub("old","z")
    rise=h.div(h.add(h.max(0,need),h.sub(den,1)),den)
    pos=h.choose(short,h.max(0,h.add(h.add(8*B,diff),rise)),0)
    fall=h.div(h.max(0,h.sub(0,need)),den)
    neg=h.max(0,h.sub(h.sub(8*B,diff),fall))
    rest=h.choose(short,UNSAFE,h.choose(h.comp("eq","c",0),0,neg))
    h.end(h.choose(ok,h.choose(h.comp("gt","c",0),pos,rest),UNSAFE))

    z,v=cols("z"),cols("t")
    h=fn("choose","j c old "+" ".join(z+v),True)
    ok=h.both(h.inside("j",0,7),h.inside("c",-8*B,8*B),h.inside("old",-4*B,4*B),
              *(h.inside(i,-16*B,16*B) for i in z),*(h.inside(i,-MONEY,MONEY) for i in v))
    ready=h.both(*(h.comp("ge",a,T) for a in v))
    low=0
    for x,y in zip(z,v):
        low=h.max(low,h.call("bound","c","old",x,y))
    oriented=h.sub(h.div(h.add(low,DELTA-1),DELTA),1024)
    grid=h.choose(h.comp("gt","c",0),oriented,h.sub(0,oriented))
    diff=h.sub(h.mul(grid,DELTA),"old")
    cost=h.mul(KEY,h.mul(diff,diff))
    key=h.sum([cost,h.mul("j",2048),grid,1025])
    trial=h.choose(h.inside(grid,-1024,1023),key,-1)
    h.end(h.choose(ok,h.choose(ready,0,trial),-1))

    h=fn("elect_row","a b")
    a=h.inside("a",0,(MAX+1)*KEY)
    b=h.inside("b",0,(MAX+1)*KEY)
    h.end(h.choose(a,h.choose(b,h.min("a","b"),"a"),h.choose(b,"b",-1)))

    keys=cols("k")
    h=fn("fuse","shift "+" ".join(keys),True)
    ok=h.both(h.inside("shift",-8*B,8*B),*(h.inside(i,0,(MAX+1)*KEY) for i in keys))
    count=h.sum([h.choose(h.comp("eq",i,0),0,1) for i in keys+["shift"]])
    loss=h.sum([h.div(h.max(0,h.sub(j,1)),KEY) for j in keys]+[h.mul("shift","shift")])
    h.end(h.choose(ok,h.add(h.mul(count,UNIT),loss),-1))

    h=fn("elect","current previous budget criterion",True)
    ok=h.both(h.inside("budget",0,9),h.inside("criterion",0,1))
    def evaluate(name):
        n=h.div(name,UNIT)
        cost=h.sub(name,h.mul(n,UNIT))
        accept=h.both(h.inside(name,0,10*UNIT-1),h.inside(n,0,"budget"),
                      h.inside(cost,0,h.mul(MAX,n)))
        key=h.choose(h.comp("eq","criterion",0),name,h.add(h.mul(cost,16),n))
        return accept,key
    allowed,val=evaluate("current")
    valid,prior=evaluate("previous")
    update=h.choose(h.comp("lt",val,prior),"current","previous")
    result=h.choose(allowed,h.choose(valid,update,"current"),h.choose(valid,"previous",-1))
    h.end(h.choose(ok,result,-1))


def writeback():
    h=fn("word","i planned grid parent current reason",True)
    decoder=h.comp("ge","i",112)
    position=h.comp("lt",h.rem("i",14),8)
    a=h.absolute("grid")
    grid_ok=h.any(*(h.comp("eq",a,i) for i in (128,256,512)))
    pattern=h.any(h.both(decoder,grid_ok),h.both(h.comp("lt","i",112),position))
    valid=h.both(h.inside("i",0,127),h.comp("eq","i","planned"),
                 h.inside("grid",-1024,1023),h.inside("reason",0,8),
                 h.inside("parent",0,2**32-1),
                 h.inside(h.rem("parent",2**31),0,bits(8.)),pattern)
    raw=0
    for k in range(11):
        exponent=(127-7+k)*2**23
        fraction=h.mul(h.sub(a,2**k),2**(23-k))
        raw=h.choose(h.comp("ge",a,2**k),h.add(exponent,fraction),raw)
    word=h.add(raw,h.choose(h.comp("lt","grid",0),2**31,0))
    forward=h.comp("eq","reason",0)
    expected=h.choose(forward,"parent",word)
    different=h.any(h.comp("lt",word,"parent"),h.comp("gt",word,"parent"))
    accepted=h.both(valid,different,h.comp("eq",expected,"current"))
    h.end(h.choose(accepted,h.choose(forward,word,"parent"),-1))

    h=fn("reject","margin mismatch count planned budget")
    a=h.choose(h.inside("margin",T,MONEY),0,1)
    b=h.choose(h.comp("eq","mismatch",0),0,2)
    ok=h.both(h.inside("budget",0,9),h.inside("count",0,"budget"),h.comp("eq","count","planned"))
    h.end(h.sum([a,b,h.choose(ok,0,4)]))


def generate():
    OUT.clear()
    EXPORTS.clear()
    bellman()
    network()
    solver()
    writeback()
    head=["hia-asm.v1 hepta.hia.program.v8 wb_horizon","exports("+",".join(EXPORTS)+")"]
    return ("\n".join(head+OUT)+"\n").encode()


if __name__=="__main__":
    data=generate()
    (HERE/"horizon.hia").write_bytes(data)
    print(len(data),EXPORTS)
