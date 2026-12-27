"""Streaming audit of pinned Qwen down-projection BF16 edits."""
from release import H,W,HERE,ROWS,COUNTS
OUT=[]
ABI={}


class Assembly:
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

def kernel(name,args,trap=False):
    ABI[name]=len(args.split())
    return Assembly('bf_'+name,args,trap)


def finite(h,w):
    return h.both(h.inside(w,0,65535),h.comp('lt',h.op('bit.and',w,32640),32640))


def numerical():
    h=kernel('round32','x',True)
    ok=h.both(h.inside('x',0,2**32-1),h.comp('lt',h.op('bit.and','x',0x7f800000),0x7f800000))
    upper=h.div('x',65536)
    carry=h.op('bit.and',upper,1)
    # ties to even
    out=h.div(h.sum(['x',32767,carry]),65536)
    h.end(h.choose(h.both(ok,finite(h,out)),out,-1))

    h=kernel('edge','w high')
    # First and last nonnegative-magnitude FP32 encodings rounding to |w|.
    valid=h.both(finite(h,'w'),h.inside('high',0,1))
    a=h.op('bit.and','w',32767)
    odd=h.op('bit.and',a,1)
    center=h.mul(a,65536)
    low=h.max(0,h.add(h.sub(center,32768),odd))
    high=h.sub(h.add(center,32768),odd)
    h.end(h.choose(valid,h.choose(h.comp('eq','high',1),high,low),-1))


def stream():
    h=kernel('item','idx ordinal previous tile col offered original target current reverse',True)
    valid=h.both(h.inside('ordinal',0,H*64-1),h.inside('col',0,W-1),h.inside('idx',0,H*W-1),
        h.inside('previous',-1,H*W-1),h.comp('lt','previous','idx'),
        h.comp('eq','tile',h.div('ordinal',1024)),
        h.comp('eq',h.div('idx',W),h.div('ordinal',64)),h.comp('eq',h.rem('idx',W),'col'),
        h.inside('offered','idx',H*W),h.inside('reverse',0,1))
    active=h.comp('eq','offered','idx')
    differs=h.any(h.comp('lt','original','target'),h.comp('gt','original','target'))
    ok=h.both(finite(h,'original'),finite(h,'target'),
              h.any(h.comp('gt','offered','idx'),differs))
    after=h.choose(active,'target','original')
    reverse=h.comp('eq','reverse',1)
    seen=h.choose(reverse,after,'original')
    out=h.choose(reverse,'original',after)
    result=h.add(out,h.choose(active,65536,0))
    h.end(h.choose(h.both(valid,ok,h.comp('eq',seen,'current')),result,-1))

    h=kernel('finish','layer seen written rows columns tail base target')
    first=h.comp('eq','layer',0)
    ok=h.both(h.inside('layer',0,1),h.comp('eq','seen',H*64),
              h.comp('eq','written',h.choose(first,*COUNTS)),
              h.comp('eq','rows',h.choose(first,*ROWS)),
              h.comp('eq','columns',64),h.comp('eq','tail',H*W),
              h.comp('eq','base',1),h.comp('eq','target',1))
    h.end(h.choose(ok,1,0))

    h=kernel('commit','lower upper restored fault')
    ok=h.both(h.comp('eq','lower',1),h.comp('eq','upper',1),
              h.comp('eq','restored',128),h.comp('eq','fault',0))
    h.end(h.choose(ok,1,0))


def generate():
    OUT.clear()
    ABI.clear()
    numerical()
    stream()
    head=['hia-asm.v1 hepta.hia.program.v8 bf16_stream','exports('+','.join('bf_'+k for k in ABI)+')']
    return ('\n'.join(head+OUT)+'\n').encode()


if __name__=='__main__':
    data=generate()
    (HERE/'stream.hia').write_bytes(data)
    print(ABI,len(data))
