"""Outward rounded affine action bounds from caller-provided intervals."""
import generate as em
from generate import Writer,R,W,I,add,mul,div,mod,ne,lt,gt,choose,outside,either,read,store
def make():
    em.g=g=Writer("dominance")
    g.read("rd",8)
    g.write(8)
    b,z=g.block("entry",[R,W],"dominance",result="u32")
    n=g.length(b);S=1<<28
    bad=either(outside(n,224,224*2048),ne(mod(n,224),0),ne(g.length(z),mul(div(n,224),16)))
    g.br(bad,("bad",),("row",b,z,div(n,224),0))
    a=[R,W,I,I]
    b,z,n,r=g.block("row",a)
    g.lines.append("  jump "+g.edge("next",b,z,n,r,0,0,0,0,0))
    inner=a+[I]*5
    b,z,n,r,j,x,y,sl,su=g.block("next",inner)
    off=add(mul(28,r),mul(j,4))
    pl,pu,vl,vu=[read(b,add(off,i))for i in range(4)]
    bad=either(outside(pl,0,S),outside(pu,pl,S),outside(vl,-8*S,8*S),outside(vu,vl,8*S))
    l=mul(vl,choose(lt(vl,0),pu,pl))
    h=mul(vu,choose(gt(vu,0),pu,pl))
    g.br(bad,("bad",),("step",b,z,n,r,add(j,1),add(x,l),add(y,h),add(sl,pl),add(su,pu)))
    b,z,n,r,j,x,y,sl,su=g.block("step",inner)
    g.br(lt(j,7),("next",b,z,n,r,j,x,y,sl,su),("mass",b,z,n,r,x,y,sl,su))
    b,z,n,r,x,y,sl,su=g.block("mass",a+[I]*4)
    g.br(either(gt(sl,S),lt(su,S)),("bad",),("emit",b,z,n,r,x,y))
    b,z,n,r,x,y=g.block("emit",a+[I]*2)
    store(z,mul(r,2),x);store(z,add(mul(r,2),1),y)
    q=add(r,1)
    g.br(lt(q,n),("row",b,z,n,q),("endok",))
    g.done()
if __name__=="__main__":make()
