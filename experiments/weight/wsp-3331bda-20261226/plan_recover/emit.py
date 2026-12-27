"""HIA control logic for one bounded, isolated REA transaction."""
from functools import reduce
from pathlib import Path
import json

ABI={'equal':8,'word':4,'edge':2,'action':10}
# PREP=1, SENT=2, PATCH=3, VALID=4, UNDO=5, BACK=6, DONE=7, ABORT=8
EDGES=[(0,1),(1,2),(1,8),(2,3),(3,4),(3,5),(4,5),(5,6),(6,7)]
# 10=ABORT,11=ADOPT_PATCH,12=INTEND_UNDO,13=RESTORE,14=ADOPT_RESTORE,
# 15=CONFIRM,16=READ_ONLY,17=UNTOUCHED, -1=HALT
ACTIONS=[(1,0,0,10),(2,1,0,11),(3,1,0,12),(4,1,0,12),
         (5,1,0,13),(5,1,1,14),(6,1,1,15),(7,1,1,16),(8,0,0,17)]
BITS=0x3fe8000000000000


class Function:
    def __init__(self,name,fields):
        assert len(fields.split())==ABI[name]
        params=','.join(k+':i64' for k in fields.split())
        self.code=[f'fn rr_{name}({params}) -> (i64) effects() entry(entry)',f'block entry({params})']
        self.const={}

    def expr(self,op,*args,extra=''):
        def arg(x):
            if type(x) is str:
                return x
            if x not in self.const:
                self.const[x]=self.expr('const',extra=' '+json.dumps({'value':x},separators=(',',':')))
            return self.const[x]
        ins=','.join(map(arg,args))
        k=f'x{len(self.code)}'
        tp='bool' if op.startswith(('bool.','compare.')) else 'i64'
        self.code.append(f'  {k}:{tp} = {op}({ins}){extra}')
        return k

    def match(self,*pairs):
        return reduce(lambda a,b:self.expr('bool.and',a,b),(self.expr('compare.eq',a,b) for a,b in pairs))

    def choose(self,test,yes,no):
        return self.expr('select',test,yes,no)

    def done(self,x):
        return self.code+[f'  ret({x})','end']


def generate():
    out=['hia-asm.v1 hepta.hia.program.v8 plan_recover','exports('+','.join('rr_'+k for k in ABI)+')']
    f=Function('equal','a b c d e f g h')
    out+=f.done(f.choose(f.match(*zip('abcd','efgh')),1,0))
    f=Function('word','index old proposed reverse')
    fw=f.match(('index',2),('old',0),('proposed',BITS),('reverse',0))
    rv=f.match(('index',2),('old',BITS),('proposed',0),('reverse',1))
    out+=f.done(f.choose(fw,BITS,f.choose(rv,0,-1)))
    f=Function('edge','previous current')
    ok=-1
    for p,q in EDGES:
        ok=f.choose(f.match(('previous',p),('current',q)),q,ok)
    out+=f.done(ok)
    f=Function('action','stage patches restores source chain disk handles approved locked blocked')
    trusted=f.match(*[(k,1) for k in ('source','chain','disk','handles','approved','locked')],('blocked',0))
    action=-1
    for s,p,r,k in ACTIONS:
        action=f.choose(f.match(('stage',s),('patches',p),('restores',r)),k,action)
    out+=f.done(f.choose(trusted,action,-1))
    return ('\n'.join(out)+'\n').encode()


if __name__=='__main__':
    with Path(__file__).with_name('recover.hia').open('xb') as f:
        f.write(generate())
