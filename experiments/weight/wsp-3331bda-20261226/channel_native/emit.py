"""Emit stateless integer HIA kernels. The host schedules matrix coordinates only."""
from common import D,N,C,L,R,Q,H as DEN,S,G,V,BAD,UNIT,F32,HERE,MIN_GAIN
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
        return self.op("call",*args,extra=' {"function":"ch_'+name+'"}')


    def dot(self,u,v):
        return self.sum([self.mul(a,b) for a,b in zip(u,v,strict=True)])

    def rounded(self,x,d):
        # Signed nearest, exact half ties away from zero.
        v=self.div(self.add(self.absolute(x),self.div(d,2)),d)
        return self.choose(self.comp("lt",x,0),self.sub(0,v),v)

    def ceil(self,x,d):
        return self.div(self.add(x,self.sub(d,1)),d)

    def valid(self,ok,value):
        self.end(self.choose(ok,value,BAD))


def fn(name,args,trap=False):
    EXPORTS["ch_"+name]=len(args.split())
    return H("ch_"+name,args,trap)


def cols(c,n=7):
    return [c+str(i) for i in range(n)]


def moments():
    v=cols('z')
    h=fn('row','label '+' '.join(v))
    ok=h.both(h.inside('label',0,6),*(h.inside(x,0,D) for x in v),h.comp('eq',h.sum(v),D))
    h.end(h.choose(ok,1,0))

    h=fn('hot','label i')
    h.end(h.choose(h.comp('eq','label','i'),D,0))
    h=fn('add','a b')
    h.end(h.add('a','b'))
    h=fn('seven',' '.join(v))
    h.end(h.sum(v))
    h=fn('mac','s x y')
    h.end(h.add('s',h.mul('x','y')))
    h=fn('prior','count',True)
    h.valid(h.both(h.inside('count',0,L),h.comp('eq',h.rem('count',D),0)),
            h.add(h.div('count',D),1))
    h=fn('moment','xy sx sy diag')
    dot=h.sub(h.mul(32,'xy'),h.mul('sx','sy'))
    h.end(h.add(dot,h.mul('diag',R//16)))
    h=fn('round','x',True)
    h.valid(h.inside('x',-R,R),h.rounded('x',DEN))
    h=fn('low','x high')
    z=h.sub('x',h.mul('high',DEN))
    h.valid(h.inside(z,-DEN//2,DEN//2),z)


def linear():
    v,x=cols('z'),cols('x')
    h=fn('elim','a left top pivot',True)
    step=h.rounded(h.mul('left','top'),h.max(1,'pivot'))
    value=h.sub('a',step)
    ok=h.both(h.inside('pivot',Q//32,Q),h.inside('left',-Q,Q),
              h.inside('top',-Q,Q),h.inside('a',-Q,Q),h.inside(value,-Q,Q))
    h.valid(ok,value)
    h=fn('back','pivot rhs '+' '.join(v+x),True)
    need=h.sub(h.mul('rhs',Q),h.dot(v,x))
    raw=h.rounded(need,h.max('pivot',1))
    h.valid(h.both(h.inside('pivot',Q//32,Q),h.inside(raw,-3*Q,3*Q)),raw)
    h=fn('residual','rhs '+' '.join(v+x))
    h.end(h.sub(h.dot(v,x),h.mul('rhs',Q)))
    h=fn('bound','high low',True)
    # Both residual components retain their signs until this exact sum.
    err=h.absolute(h.add(h.mul('high',DEN),'low'))
    h.valid(h.both(h.inside('high',-8*Q,8*Q),h.inside('low',-12*R,12*R)),
            h.ceil(err,R//16))
    h=fn('cover','maxerr')
    h.valid(h.inside('maxerr',0,4096),h.add(h.mul('maxerr',4),1))
    h=fn('center','z sum')
    rc=h.sub(h.mul(7,'z'),'sum')
    h.valid(h.inside(rc,-21*Q,21*Q),rc)
    h=fn('project','z sum')
    h.end(h.sub(h.mul(7,'z'),'sum'))
    h=fn('direction','z '+' '.join(v+x),True)
    raw=h.sub(h.mul(L,'z'),h.dot(v,x))
    d=h.rounded(raw,7*L)
    h.valid(h.inside(d,-6*Q,6*Q),d)
    h=fn('hi','a b')
    h.end(h.max('a','b'))
    h=fn('lo','a b')
    h.end(h.min('a','b'))


def channel():
    z=cols('z')
    h=fn('scale','d err count mode',True)
    high=h.comp('eq','mode',1)
    emit=h.comp('eq','mode',2)
    selected=h.choose(high,h.add('d','err'),h.sub('d','err'))
    den=h.max(1,h.mul(-312,selected))
    num=h.sub(h.mul(7*S*Q,'count'),h.choose(emit,312*S*(Q//G),0))
    value=h.choose(high,h.ceil(num,den),h.div(num,den))
    allowed=h.both(h.inside('count',1,33),h.inside('mode',0,2),
                   h.inside('d',-6*Q,6*Q),h.inside('err',0,16385))
    h.valid(allowed,h.min(S,value))
    h=fn('numerator','count scale direction')
    raw=h.add(h.mul('count',S*Q),h.mul(39,h.mul('scale','direction')))
    h.valid(h.inside(raw,0,UNIT*G),raw)
    h=fn('quot','raw',True)
    h.end(h.div('raw',UNIT))
    h=fn('rest','raw',True)
    h.end(h.rem('raw',UNIT))
    h=fn('deficit',' '.join(z))
    leftover=h.sub(G,h.sum(z))
    h.valid(h.inside(leftover,0,7),leftover)
    h=fn('allocate','j own left base count '+' '.join(z))
    higher=[]
    for i,v in enumerate(z):
        first=h.any(h.comp('gt',v,'own'),h.both(h.comp('eq',v,'own'),h.comp('lt',i,'j')))
        higher.append(h.choose(first,1,0))
    raw=h.add('base',h.choose(h.comp('lt',h.sum(higher),'left'),1,0))
    ok=h.both(h.inside(raw,1,G-1),h.inside('left',0,7),h.inside('count',1,33),
              h.comp('ge',h.mul(312,raw),h.mul(G,'count')))
    h.valid(ok,raw)
    h=fn('error','d err lower upper',True)
    spread=h.mul(h.absolute('d'),h.sub('upper','lower'))
    bound=h.sum([Q//G,'err',h.ceil(spread,S)])
    h.valid(h.both(h.inside('lower',0,'upper'),h.inside('upper',0,S)),bound)


def readback():
    h=fn('prob','count',True)
    h.end(h.rounded(h.mul(G,'count'),39))
    v,w=cols('f'),cols('w')
    h=fn('predict',' '.join(v+w),True)
    h.end(h.rounded(h.dot(v,w),D))
    h=fn('loss','y j pred')
    e=h.sub('pred',h.choose(h.comp('eq','y','j'),G,0))
    h.end(h.mul(e,e))
    h=fn('word','i value original current inverse',True)
    valid=h.both(h.inside('i',0,48),h.inside('value',1,G-1),h.inside('inverse',0,1))
    base=h.choose(h.comp('eq',h.rem('i',8),0),F32,0)
    number=0
    for k in range(23):
        mantissa=h.mul(h.sub('value',1<<k),1<<(23-k))
        word=h.add(mantissa,(127+k-23)<<23)
        number=h.choose(h.comp('ge','value',1<<k),word,number)
    forward=h.comp('eq','inverse',0)
    match=h.comp('eq',h.choose(forward,base,number),'current')
    h.valid(h.both(valid,h.comp('eq',base,'original'),match),h.choose(forward,number,base))
    h=fn('permit','count budget parent valid')
    ok=h.both(h.comp('eq','count',49),h.inside('budget',49,49),
              h.comp('eq','parent',1),h.comp('eq','valid',1))
    h.end(h.choose(ok,1,0))
    h=fn('decision','permit n original prior proposed mismatch limit')
    # refusal mask: 1 precondition, 2 readback, 4 insufficient improvement, 8 worse than prior, 16 error budget
    ok=h.both(h.comp('eq','permit',1),h.comp('eq','n',V),
              *(h.inside(v,0,V*7*G*G) for v in ('original','prior','proposed')))
    flags=[h.choose(ok,0,1),h.choose(h.comp('eq','mismatch',0),0,2),
           h.choose(h.comp('ge',h.sub('original','proposed'),MIN_GAIN),0,4),
           h.choose(h.comp('le','proposed','prior'),0,8),
           h.choose(h.inside('limit',0,Q//512),0,16)]
    h.end(h.sum(flags))


def generate():
    OUT.clear()
    EXPORTS.clear()
    moments()
    linear()
    channel()
    readback()
    start=['hia-asm.v1 hepta.hia.program.v8 channel_readout','exports('+','.join(EXPORTS)+')']
    return ('\n'.join(start+OUT)+'\n').encode()


if __name__=='__main__':
    code=generate()
    (HERE/'channel.hia').write_bytes(code)
    print(len(code),EXPORTS)
