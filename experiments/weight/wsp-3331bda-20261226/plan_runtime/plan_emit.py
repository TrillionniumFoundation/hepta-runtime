"""Generate a small integer-only HIA program for the fixed plan language."""
from pathlib import Path
from functools import reduce
import json

ARITY={'pin':8,'type':6,'word':7,'transition':2,'gate':10}


class Function:
    def __init__(self,name,args):
        params=','.join(k+':i64' for k in args.split())
        assert len(params.split(','))==ARITY[name]
        self.code=[f'fn pl_{name}({params}) -> (i64) effects() entry(entry)',f'block entry({params})']
        self.constants={}

    def arg(self,v):
        if type(v) is str:
            return v
        if v not in self.constants:
            self.constants[v]=self.op('const',extra=' '+json.dumps({'value':v},separators=(',',':')))
        return self.constants[v]

    def op(self,expr,*args,extra=''):
        inputs=','.join(map(self.arg,args))
        value=f'z{len(self.code)}'
        kind='bool' if expr.startswith(('compare.','bool.')) else 'i64'
        self.code.append(f'  {value}:{kind} = {expr}({inputs}){extra}')
        return value

    def both(self,*conditions):
        return reduce(lambda x,y:self.op('bool.and',x,y),conditions)

    def either(self,*conditions):
        return reduce(lambda x,y:self.op('bool.or',x,y),conditions)

    def equal(self,x,y):
        return self.op('compare.eq',x,y)

    def between(self,x,lo,hi):
        return self.both(self.op('compare.ge',x,lo),self.op('compare.le',x,hi))

    def choose(self,f,x,y):
        return self.op('select',f,x,y)

    def end(self,value):
        self.code.extend([f'  ret({value})','end'])
        return self.code


def generate():
    source=['hia-asm.v1 hepta.hia.program.v8 plan_runtime','exports('+','.join('pl_'+k for k in ARITY)+')']
    f=Function('pin','a b c d e g h j')
    same=f.both(*(f.equal(k,l) for k,l in zip('abcd','eghj')))
    source+=f.end(f.choose(same,1,0))
    f=Function('type','version tool pair parent card budget')
    base=f.both(f.equal('version',1),f.between('tool',0,3),f.between('pair',0,1),
                f.equal('parent',1),f.equal('card',1),f.equal('budget',126))
    allowed=f.either(f.equal('pair',1),f.equal('tool',0),f.between('tool',2,3))
    words=f.choose(f.equal('tool',0),0,f.choose(f.equal('tool',3),126,1))
    tag=f.op('int.add.wrap',f.op('int.mul.wrap','tool',256),words)
    source+=f.end(f.choose(f.both(base,allowed),tag,-1))
    f=Function('word','tool role index last count old new')
    valid=f.both(f.between('tool',1,3),f.between('role',1,4),f.between('last',-1,4079),
                 f.op('compare.gt','index','last'),f.between('count',1,126))
    bounds=f.either(*(f.both(f.equal('role',r),f.between('index',0,n-1)) for r,n in enumerate((4080,48,192,4),1)))
    ordinary=f.both(f.between('tool',1,2),f.equal('count',1))
    rank=f.both(f.equal('tool',3),f.equal('role',3),f.between('index',0,143),
                f.op('compare.gt',f.op('bit.and','index',7),0))
    expo=0x7ff0000000000000
    finite=f.both(*(f.op('compare.lt',f.op('bit.and',k,expo),expo) for k in ('old','new')))
    different=f.either(f.op('compare.lt','old','new'),f.op('compare.gt','old','new'))
    source+=f.end(f.choose(f.both(valid,bounds,f.either(ordinary,rank),finite,different),1,0))
    f=Function('transition','state event')
    result=-1
    for lo,hi,event,after in [(0,0,1,1),(1,1,2,2),(2,2,3,11),(2,2,4,3),(3,3,5,4),
                             (4,4,6,5),(5,5,7,6),(4,6,8,7),(6,7,9,8),(8,8,10,9),
                             (0,3,11,10),(4,8,12,12)]:
        valid=f.both(f.between('state',lo,hi),f.equal('event',event))
        result=f.choose(valid,after,result)
    source+=f.end(result)
    f=Function('gate','linked rows worlds oldwrong wrong actions served first second policy')
    checks=[f.equal('linked',1),f.equal('rows',64),f.equal('worlds',16),f.between('oldwrong',1,64),
            f.equal('wrong',0),f.equal('actions',0),f.equal('served',1),
            f.between('first',1,12<<36),f.between('second',1,12<<36),f.equal('policy',1)]
    bits=[f.choose(x,0,1<<i) for i,x in enumerate(checks)]
    source+=f.end(reduce(lambda a,b:f.op('int.add.wrap',a,b),bits))
    return ('\n'.join(source)+'\n').encode()


if __name__=='__main__':
    Path(__file__).with_name('plan.hia').write_bytes(generate())
