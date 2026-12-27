"""Generate the six native scalar integer kernels."""
from pathlib import Path
from refine import B,U,ABI
from emit_guard import Kernel,OUT,FN,col

def generate():
    OUT.clear()
    FN.clear()
    a,b=col('a'),col('b')
    h=Kernel('dot',['s']+a+b)
    v=h.add('s',h.dot(a,b))
    h.done(v,h.limit('s',0,1<<61),*(h.limit(x,0,B) for x in a+b),h.limit(v,0,1<<61))
    h=Kernel('carry',['n'],True)
    h.done(h.div('n',B),h.limit('n',0,1<<61))
    h=Kernel('digit',['n'],True)
    h.done(h.sub('n',h.mul(h.div('n',B),B)),h.limit('n',0,1<<61))
    h=Kernel('pack',['hi','lo'])
    t=h.add(h.mul('hi',B),'lo')
    h.done(t,h.limit('hi',0,B),h.limit('lo',0,B-1),h.limit(t,0,U))

    h=Kernel('best',[v for p in zip(a,b) for v in p])
    j,x,y=0,a[0],b[0]
    for i in range(1,7):
        larger=h.op('bool.or',h.op('compare.gt',a[i],x),
                    h.ands(h.eq(a[i],x),h.op('compare.gt',b[i],y)))
        j=h.select(larger,i,j)
        x=h.select(larger,a[i],x)
        y=h.select(larger,b[i],y)
    h.done(j,*(h.limit(x,0,U) for x in a),*(h.limit(x,0,U-1) for x in b))

    h=Kernel('prove',['j','a','b','c','d','t'])
    delta=h.sub('a','c')
    low=h.sub(h.sub('b','d'),h.add(h.mul(2,'t'),1))
    large=h.op('compare.gt',delta,1)
    cross=h.ands(h.eq(delta,1),h.op('compare.gt',h.add(low,U),0))
    same=h.ands(h.eq(delta,0),h.op('compare.gt',low,0))
    accepted=h.op('bool.or',large,h.op('bool.or',cross,same))
    h.done(h.select(accepted,'j',-1),h.limit('j',0,6),
           h.limit('a',0,U),h.limit('b',0,U-1),h.limit('c',0,U),h.limit('d',0,U-1),h.limit('t',0,7))
    if {k.replace('cg_','rf_'):n for k,n in FN.items()}!=ABI:
        raise ValueError('ABI drift')
    lines=['hia-asm.v1 hepta.hia.program.v8 channel_refine','exports('+','.join(ABI)+')',*OUT]
    return ('\n'.join(lines)+'\n').replace('cg_','rf_').encode()

if __name__=='__main__':
    Path(__file__).with_name('refine.hia').write_bytes(generate())
