"""Incremental emitter. Prior probe/solver/word ABI is kept unchanged."""
from control import B,DELTA,MONEY,T,HERE
from emit import generate as original,OUT,EXPORTS,fn,cols


def generate_grid():
    original()
    h=fn('front','sign old z total same coeff cur base grid',True)
    def signed(x):
        return h.any(h.comp('eq',x,1),h.comp('eq',x,-1))
    allowed=h.any(*(h.comp('eq','grid',i) for i in (-1024,0,1023)))
    ok=h.both(signed('sign'),h.inside('old',-4*B,4*B),h.inside('z',-16*B,16*B),
              h.inside('total',-MONEY,MONEY),h.inside('same',0,1),h.inside('coeff',-8*B,8*B),
              h.inside('cur',-16*B,16*B),h.inside('base',-4*B,4*B),allowed)
    alt=h.add(h.sub('cur','base'),h.mul('grid',DELTA))
    before=h.max(0,'cur')
    after=h.choose(h.comp('eq','grid',0),before,h.max(0,alt))
    final=h.add('total',h.mul('coeff',h.sub(after,before)))
    hidden=h.choose(h.comp('eq','same',1),after,h.max('z',0))
    val=h.add(h.sub(T,final),h.mul(hidden,h.add(4*B,h.mul('sign','old'))))
    den=h.mul(DELTA,hidden)
    quotient=h.div(h.add(h.max(0,val),h.sub(den,1)),h.max(1,den))
    cut=h.choose(h.comp('gt',den,0),h.min(513,h.sub(quotient,512)),513)
    result=h.choose(h.comp('le',val,0),-512,cut)
    h.end(h.choose(ok,result,514))

    h=fn('grid_rank','i old grid '+' '.join(cols('p')),True)
    ok=h.both(h.inside('i',0,15),h.inside('grid',-512,512),h.inside('old',-4*B,4*B))
    diff=h.absolute(h.sub(h.mul('grid',DELTA),'old'))
    ok=h.both(ok,h.comp('gt',diff,0))
    n=1
    for p in cols('p'):
        y=h.absolute(p)
        fixed=h.sub(h.div(y,1027),513)
        flexible=h.sub(h.rem(y,1027),513)
        oriented=h.choose(h.comp('gt',p,0),'grid',h.sub(0,'grid'))
        ok=h.both(ok,h.inside(flexible,-512,512),h.inside(fixed,flexible,513),
                  h.comp('ge',oriented,flexible))
        n=h.add(n,h.choose(h.comp('ge',oriented,fixed),0,1))
    cost=h.add(h.mul(n,8*B+1),diff)
    key=h.add(h.mul(cost,16384+16),h.add(h.mul('i',1025),h.add(512,'grid')))
    h.end(h.choose(ok,key,-1))

    h=fn('word_grid','i planned grid parent current reason',True)
    dec=h.inside('i',112,127)
    permit=h.both(h.comp('eq','i','planned'),h.inside('grid',-512,512))
    idx=h.choose(dec,0,'i')
    target=h.choose(dec,0,'planned')
    word=h.call('word',idx,target,'grid','parent','current','reason')
    h.end(h.choose(h.any(h.comp('lt','i',112),permit),word,-1))
    hdr=['hia-asm.v1 hepta.hia.program.v8 wb_frontier','exports('+','.join(EXPORTS)+')']
    return ('\n'.join(hdr+OUT)+'\n').encode()


if __name__=='__main__':
    data=generate_grid()
    (HERE/'atlas.hia').write_bytes(data)
    print(len(data))
