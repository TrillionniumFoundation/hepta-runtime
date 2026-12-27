"""Emit the native integer contracts. Small writer shared with the TR04 studies."""
from train import HERE,P,Q,BAD,bits
OUT=[]
ABI={}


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

def kernel(name,args,trap=False):
    ABI[name]=len(args.split())
    return H('tr_'+name,args,trap)


def issue():
    h=kernel('draw','rng',True)
    good=h.inside('rng',1,P-1)
    nxt=h.rem(h.mul(48271,'rng'),P)
    h.end(h.choose(good,nxt,-1))
    h=kernel('amplitude','rng',True)
    h.end(h.choose(h.inside('rng',1,P-1),h.add(5,h.div('rng',2**29)),-1))
    h=kernel('clock','t lr cursor rng correct idx amp n',True)
    rate=h.mul(h.sub(1018,h.div('t',4)),2**52)
    stage=h.mul(2,'t')
    checks=h.both(h.inside('t',0,128),h.comp('eq',rate,'lr'),
                  h.comp('eq','cursor',h.rem(h.add(stage,1),8)),
                  h.comp('eq','idx',h.rem(stage,8)),h.inside('rng',1,P-1),
                  h.comp('eq','rng','correct'),h.comp('eq','n',1),
                  h.comp('eq','amp',h.add(5,h.div('rng',2**29))))
    h.end(h.choose(checks,1,0))
    h=kernel('choose','j score previous')
    ok=h.both(h.inside('j',0,31),h.inside('score',0,2**54),h.inside('previous',0,2**61-1))
    priority=h.add(h.mul(64,'score'),h.sub(32,'j'))
    h.end(h.choose(ok,h.max('previous',priority),-1))


def numerical():
    h=kernel('moments','g m second after_m after_v')
    good=h.both(*(h.inside(i,-8*Q,8*Q) for i in ('g','m','after_m')),
                *(h.inside(i,0,64*Q) for i in ('second','after_v')))
    a=h.sub(h.sub(h.mul(8,'after_m'),h.mul(7,'m')),'g')
    b=h.sub(h.mul(h.sub(h.mul(32,'after_v'),h.mul(31,'second')),Q),h.mul('g','g'))
    ok=h.both(good,h.inside(a,-9,9),h.inside(b,-64*Q,64*Q))
    h.end(h.choose(ok,1,0))

    h=kernel('word','role j before current proposal inverse')
    maxsize=h.choose(h.comp('eq','role',4),6,31)
    domain=h.both(h.inside('role',0,4),h.inside('j',0,maxsize),h.inside('inverse',0,1))
    magnitude=bits(2.**31)
    valid=h.both(*(h.inside(h.op('bit.and',v,2**63-1),0,magnitude) for v in ('before','proposal')))
    nonnegative=h.both(h.comp('ge','before',0),h.comp('ge','proposal',0))
    signed=h.any(h.comp('eq','role',0),h.comp('eq','role',1),h.comp('eq','role',3))
    rev=h.comp('eq','inverse',1)
    expected=h.choose(rev,'proposal','before')
    out=h.choose(rev,'before','proposal')
    ok=h.both(domain,valid,h.any(nonnegative,signed),h.comp('eq',expected,'current'))
    h.end(h.choose(ok,out,BAD))


def publication():
    h=kernel('binding','slot previous correct')
    m=1
    for n in range(1,5):
        m=h.choose(h.comp('eq','slot',n),1<<n,m)
    allowed=h.both(h.inside('slot',0,4),h.inside('previous',0,h.sub(m,1)),h.inside('correct',0,1))
    h.end(h.choose(allowed,h.add('previous',h.mul('correct',m)),-1))
    args='mask parent clock moment replay quality manifest'
    h=kernel('gate',args)
    flags=[h.choose(h.comp('eq',v,31 if j==0 else 1),0,1<<j) for j,v in enumerate(args.split())]
    h.end(h.sum(flags))
    h=kernel('reader','head mask parent')
    ok=h.both(h.comp('eq','parent',1),h.inside('mask',0,127))
    chosen=h.both(h.comp('eq','head',1),h.comp('eq','mask',0))
    h.end(h.choose(ok,h.choose(chosen,1,0),-1))


def generate():
    OUT.clear()
    ABI.clear()
    issue()
    numerical()
    publication()
    header=['hia-asm.v1 hepta.hia.program.v8 training_cut','exports('+','.join('tr_'+k for k in ABI)+')']
    return ('\n'.join(header+OUT)+'\n').encode()


if __name__=='__main__':
    src=generate()
    (HERE/'training.hia').write_bytes(src)
    print(ABI,len(src))
