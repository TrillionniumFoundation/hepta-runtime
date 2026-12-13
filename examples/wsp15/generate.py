"""Generate typed, bounded HIA Core v8. The generated .hepta files are the portable source."""
import json
from pathlib import Path

D = Path(__file__).resolve().parent / "code"
R, W, I, U = "readbuf", "mutbuf", "i64", "usize"
HEADS = [(2,64,1,0), (4,768,2,66), (1,768,1,1610)]
BYTES = 2379 * 4

class Writer:
    def __init__(self, name):
        self.name = name
        self.lines = ["hia-asm.v1 hepta.hia.program.v8 wsp15_" + name]
        self.symbol = 0

    def fresh(self):
        self.symbol += 1
        return f"v{self.symbol}"

    def block(self, name, types, function="", result=I, effects="read,write,trap"):
        vs = [self.fresh() for _ in types]
        sig = ",".join(f"{v}:{t}" for v,t in zip(vs,types))
        if function:
            if len(self.lines)>1: self.lines.append("end")
            self.lines.append(f"fn {function}({sig}) -> ({result}) effects({effects}) entry({name})")
        self.lines.append(f"block {name}({sig})")
        return vs

    def op(self, code, *xs, t=I, **attrs):
        args = ",".join(self.val(v) for v in xs)
        v = self.fresh() if t else None
        attr = " " + json.dumps(attrs,separators=(",",":")) if attrs else ""
        self.lines.append(f"  {v+':'+t if v else '_'} = {code}({args}){attr}")
        return v

    def val(self, v):
        return v if isinstance(v,str) else self.op("const",value=v)

    def edge(self, key, *vs):
        return key + "(" + ",".join(map(self.val,vs)) + ")"

    def br(self, cond, yes, no):
        self.lines.append(f"  branch {cond} {self.edge(*yes)} {self.edge(*no)}")

    def ret(self, *vs):
        self.lines.append("  " + self.edge("ret",*vs))

    def status(self,key,code):
        self.block(key,[])
        self.ret(self.op("const",t="u32",value=code))

    def done(self):
        self.status("bad",1)
        self.status("endok",0)
        self.lines.append("end")
        (D/(self.name+".hepta")).write_text("\n".join(self.lines)+"\n")

    def call(self,name,*args,t=I):
        return self.op("call",*args,function=name,t=t)

    def cast(self,x,t):
        return self.op("int.cast",x,t=t,mode="wrap")

    def length(self,b):
        return self.cast(self.op("buffer.len",b,t=U),I)

    def read(self, name, n=4, ty=R):
        b,k = self.block("entry",[ty,I],name,effects="read,trap")
        v = 0
        for j in reversed(range(n)):
            ix = self.cast(add(mul(k,n),j),U)
            v = add(mul(v,256),self.cast(self.op("buffer.load",b,ix,t="u8"),I))
        self.ret(v)

    def write(self,n):
        b,k,z = self.block("entry",[W,I,I],"wr",result="",effects="write,trap")
        for j in range(n):
            x = shr(z,8*j) if j else z
            self.op("buffer.store",b,self.cast(add(mul(k,n),j),U),self.cast(x,"u8"),t="")
        self.ret()

def add(a,b):return g.op("int.add.wrap",a,b)
def sub(a,b):return g.op("int.sub.wrap",a,b)
def mul(a,b):return g.op("int.mul.wrap",a,b)
def div(a,b):return g.op("int.div.checked",a,b)
def mod(a,b):return g.op("int.rem.checked",a,b)
def shl(a,b):return g.op("int.shl.checked",a,b)
def shr(a,b):return g.op("int.shr.checked",a,b)
def mask(a,b):return g.op("bit.and",a,b)
def compare(a,op,b):return g.op("compare."+op,a,b,t="bool")
def eq(a,b):return compare(a,"eq",b)
def ne(a,b):return compare(a,"ne",b)
def gt(a,b):return compare(a,"gt",b)
def lt(a,b):return compare(a,"lt",b)
def either(x,*rest):
    for y in rest:x=g.op("bool.or",x,y,t="bool")
    return x
def outside(x,a,b):return either(lt(x,a),gt(x,b))
def choose(c,a,b):return g.op("select",c,a,b)
def read(b,i):return g.call("rd",b,i)
def store(b,i,x):g.call("wr",b,i,x,t="")
def exp(x):return mask(shr(x,23),255)
def mant(x):return choose(eq(exp(x),0),0,add(1<<23,mask(x,(1<<23)-1)))
def invalid(x):
    return g.op("bool.and",ne(mask(x,0x7fffffff),0),outside(exp(x),95,123),t="bool")

def accum():
    # Sum exact signed products. A binary32 value is M*2^(e-150).
    # With 95 <= e <= 123, the product at scale 2^110 is an integer
    # requiring at most 104 significant bits. Use signed base-2^52 limbs.
    g.read("rd")
    g.write(8)
    args=[R,W]
    a,z=g.block("entry",args,"accum",result="u32")
    n=g.length(a)
    cells=sum(m*d for m,d,r,k in HEADS)
    bad=either(outside(n,BYTES,64*BYTES),ne(mod(n,BYTES),0),ne(g.length(z),cells*16))
    g.br(bad,("bad",),("valid",a,z,div(n,4),0))
    a,z,n,i=g.block("valid",args+[I,I])
    g.br(invalid(read(a,i)),("bad",),("more",a,z,n,add(i,1)))
    a,z,n,i=g.block("more",args+[I,I])
    g.br(lt(i,n),("valid",a,z,n,i),("cell0",a,z,n,0))
    off=0
    for h,(m,d,r,k) in enumerate(HEADS):
        c="cell"+str(h)
        a,z,n,i=g.block(c,args+[I,I])
        g.lines.append("  jump "+g.edge("dot"+str(h),a,z,n,i,0,0,0))
        a,z,n,i,j,p,q=g.block("dot"+str(h),args+[I]*5)
        for t in range(r):
            x=read(a,add(add(j,k+t*d),mod(i,d)))
            y=read(a,add(add(j,k+r*d+t),mul(div(i,d),r)))
            v=mul(mant(x),mant(y))
            s=choose(eq(shr(x,31),shr(y,31)),1,-1)
            shift=choose(eq(v,0),0,sub(add(exp(x),exp(y)),190))
            small=lt(shift,52)
            lo=mask(shl(v,shift),(1<<52)-1)
            hi=choose(small,shr(v,choose(small,sub(52,shift),0)),shl(v,choose(small,0,sub(shift,52))))
            p=add(p,mul(s,lo))
            q=add(q,mul(s,hi))
        j=add(j,2379)
        g.br(lt(j,n),("dot"+str(h),a,z,n,i,j,p,q),("save"+str(h),a,z,n,i,p,q))
        a,z,n,i,p,q=g.block("save"+str(h),args+[I]*4)
        k=mul(add(i,off),2)
        store(z,k,p)
        store(z,add(k,1),q)
        i=add(i,1)
        next_head=("cell"+str(h+1),a,z,n,0) if h+1<len(HEADS) else ("endok",)
        g.br(lt(i,m*d),(c,a,z,n,i),next_head)
        off+=m*d
    g.done()

def rounder():
    # Input integer z scaled by 2^-p, |z|<=2^61. Round once, ties to even.
    z,p=g.block("entry",[I,I],"f32",effects="trap")
    g.br(eq(z,0),("zero",),("normal",z,p))
    g.block("zero",[])
    g.ret(0)
    z,p=g.block("normal",[I,I])
    v=choose(lt(z,0),sub(0,z),z)
    e=sub(61,p)
    for k in (32,16,8,4,2,1):
        s=choose(lt(v,1<<(62-k)),k,0)
        e=sub(e,s)
        v=shl(v,s)
    a=shr(v,38)
    a=add(a,choose(gt(add(mask(v,(1<<38)-1),mask(a,1)),1<<37),1,0))
    g.ret(add(choose(lt(z,0),1<<31,0),add(mul(add(126,e),1<<23),a)))

def project():
    # U uses Q29, W uses per-head 2^-p. B=U/32 and A=32 U^T W.
    g.read("rd",8)
    g.write(4)
    rounder()
    args=[R,W]
    a,z=g.block("entry",args,"project",result="u32")
    n=sum(m*d+m*r+1 for m,d,r,k in HEADS)
    g.br(either(ne(g.length(a),8*n),ne(g.length(z),BYTES)),("bad",),("head0",a,z))
    off=0
    for h,(m,d,r,k) in enumerate(HEADS):
        base=off+1
        mat=base+m*r
        a,z=g.block("head"+str(h),args)
        p=read(a,off)
        g.br(outside(p,31,68),("bad",),("valid"+str(h),a,z,p,base))
        a,z,p,i=g.block("valid"+str(h),args+[I,I])
        lim=choose(lt(i,mat),1<<29,(1<<30)-1)
        g.br(outside(read(a,i),sub(0,lim),lim),("bad",),("check"+str(h),a,z,p,add(i,1)))
        a,z,p,i=g.block("check"+str(h),args+[I,I])
        g.br(lt(i,mat+m*d),("valid"+str(h),a,z,p,i),("emit"+str(h),a,z,p,0))
        a,z,p,i=g.block("emit"+str(h),args+[I,I])
        total=0
        for row in range(m):
            u=read(a,add(base+row*r,div(i,d)))
            y=read(a,add(mat+row*d,mod(i,d)))
            total=add(total,mul(u,y))
        store(z,add(k,i),g.call("f32",total,add(p,24)))
        j=add(i,1)
        g.br(lt(j,r*d),("emit"+str(h),a,z,p,j),("right"+str(h),a,z,0))
        a,z,i=g.block("right"+str(h),args+[I])
        store(z,add(k+r*d,i),g.call("f32",read(a,add(base,i)),34))
        j=add(i,1)
        next_head=("head"+str(h+1),a,z) if h+1<len(HEADS) else ("endok",)
        g.br(lt(j,m*r),("right"+str(h),a,z,j),next_head)
        off=mat+m*d
    g.done()

def locate():
    # Find the maximal absolute effective-coordinate shift in Qp.
    g.read("rd",8)
    g.write(8)
    args=[R,W]
    b,z=g.block("entry",args,"locate",result="u32")
    n=g.length(b)
    bad=either(outside(n,16,16*3072),ne(mod(n,16),0),ne(g.length(z),16))
    g.br(bad,("bad",),("loop",b,z,div(n,16),0,0,-1))
    b,z,n,i,index,peak=g.block("loop",args+[I]*4)
    x=read(b,mul(i,2))
    y=read(b,add(mul(i,2),1))
    amount=choose(gt(x,y),sub(x,y),sub(y,x))
    better=gt(amount,peak)
    g.br(either(outside(x,-2**60,2**60),outside(y,-2**60,2**60)),("bad",),
         ("test",b,z,n,add(i,1),choose(better,i,index),choose(better,amount,peak)))
    b,z,n,i,index,peak=g.block("test",args+[I]*4)
    g.br(lt(i,n),("loop",b,z,n,i,index,peak),("emit",z,index,peak))
    z,index,peak=g.block("emit",[W,I,I])
    store(z,0,index)
    store(z,1,peak)
    g.ret(g.op("const",t="u32",value=0))
    g.status("bad",1)
    g.lines.append("end")
    (D/(g.name+".hepta")).write_text("\n".join(g.lines)+"\n")

def swap():
    # Preflight before any write, protect entire header, budget changed F32 words.
    g.read("rd")
    g.read("cur",4,W)
    g.write(4)
    args=[R,R,W,I]
    a,t,z,budget=g.block("entry",args,"swap",result="u32")
    bad=either(ne(g.length(a),9988),ne(g.length(z),9988),ne(g.length(t),BYTES),outside(budget,0,2379))
    g.br(bad,("bad",),("head",a,t,z,budget,0))
    a,t,z,budget,i=g.block("head",args+[I])
    g.br(ne(read(a,i),g.call("cur",z,i)),("bad",),("more",a,t,z,budget,add(i,1)))
    a,t,z,budget,i=g.block("more",args+[I])
    g.br(lt(i,118),("head",a,t,z,budget,i),("verify",a,t,z,budget,0))
    a,t,z,budget,i=g.block("verify",args+[I])
    old=read(a,add(i,118))
    new=read(t,i)
    budget=sub(budget,choose(eq(old,new),0,1))
    fail=either(invalid(old),invalid(new),lt(budget,0),ne(g.call("cur",z,add(i,118)),old))
    g.br(fail,("bad",),("step",a,t,z,budget,add(i,1)))
    a,t,z,budget,i=g.block("step",args+[I])
    g.br(lt(i,2379),("verify",a,t,z,budget,i),("copy",t,z,0))
    t,z,i=g.block("copy",[R,W,I])
    store(z,add(i,118),read(t,i))
    j=add(i,1)
    g.br(lt(j,2379),("copy",t,z,j),("endok",))
    g.done()

if __name__=="__main__":
    for f in (accum,project,locate,swap):
        g=Writer(f.__name__)
        f()
