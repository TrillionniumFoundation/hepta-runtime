"""Generate independent HIA Core v8 diagnosis routines from the WSP15 writer."""
from pathlib import Path
import sys
D=Path(__file__).resolve().parent
V15=Path(sys.argv[1]).resolve()if len(sys.argv)>1 else D.parents[1]/"wsp15"
sys.path.insert(0,str(V15))
import generate as em
from generate import Writer,R,W,I,add,sub,mul,div,mod,lt,gt,eq,ne,choose,outside,either,read,store
em.D=D/"code"
C,H,Q=2**20,2**24,2**32

def start(name):
    global g
    em.g=g=Writer(name)
    g.lines[0]="hia-asm.v1 hepta.hia.program.v8 wsp16_"+name
    g.read("rd",8);g.write(8)
    return g.block("entry",[R,W],name,result="u32")

def jump(name,*args):g.lines.append("  jump "+g.edge(name,*args))
def low(x,y):return choose(lt(x,y),x,y)
def high(x,y):return choose(gt(x,y),x,y)
def total(items):
    a=0
    for b in items:a=add(a,b)
    return a
def both(a,b):return g.op("bool.and",a,b,t="bool")
def law(w):return either(ne(total(w),C),*(outside(x,0,C)for x in w))
def margin(w,sign):
    # 10 times the fee-aware extreme projection numerator. All continuation tables
    # with nonnegative ordered rights have this common upper bound.
    coef=[40]+[max(-40,min(40,sign*j*10-1))for j in (-13,-6,-2,0,2,6,13)]
    return total(mul(x,y)for x,y in zip(w,coef))

def route():
    b,z=start("route16")
    g.br(either(ne(g.length(b),38*8),ne(g.length(z),8*8)),("bad",),("read",b,z))
    b,z=g.block("read",[R,W])
    tag,role,permit,bound,candidate,rho,tv,n,ca,pu=[read(b,k)for k in range(10)]
    a=[read(b,10+i)for i in range(8)]
    d=[read(b,18+i)for i in range(8)]
    v=[read(b,26+i)for i in range(12)]
    bad=either(ne(tag,16031),outside(role,0,5),*(outside(x,0,1)for x in (permit,bound,candidate)),
        outside(rho,0,16),outside(tv,0,C),outside(n,0,4092),outside(ca,0,n),outside(pu,0,n),gt(add(ca,pu),n),
        law(a),law(d),*(outside(x,-4*H,4*H)for x in v))
    g.br(bad,("bad",),("test",z,role,permit,bound,candidate,rho,tv,n,ca,pu,*a,*d,*v))
    z,role,permit,bound,candidate,rho,tv,n,ca,pu,*rest=g.block("test",[W]+[I]*37)
    a,d,v=rest[:8],rest[8:16],rest[16:]
    unordered=either(*(either(ne(x,0),lt(y,0),lt(w,y))for x,y,w in zip(v[::3],v[1::3],v[2::3])))
    bc,bp,tc,tp=margin(a,1),margin(a,-1),margin(d,1),margin(d,-1)
    # +1 in units of 1/(10*C) exceeds one full H tick of combined projection rounding.
    worst=low(bc,bp)
    excluded=lt(add(worst,1),1)
    required=choose(excluded,add(1,div(high(0,sub(-1,worst)),80)),0)
    transfer=total(high(0,sub(y,x))for x,y in zip(a,d))
    floor_bad=either(*(lt(mul(16,y),mul(rho,x))for x,y in zip(a,d)))
    unstable=either(*(lt(d[4],add(add(d[j],d[0]),1))for j in (1,2,3,5,6,7)))
    impossible=lt(add(add(mul(rho,worst),mul(sub(16,rho),40*C)),16),1)
    conflict=either(impossible,gt(required,tv))
    contradiction=either(both(lt(bc,0),gt(ca,0)),both(lt(bp,0),gt(pu,0)))
    # First matching condition wins. Only code 13 authorizes one volatile preview.
    tests=[(eq(role,0),1),(eq(role,1),2),(eq(role,3),3),(eq(role,5),5),
           (either(eq(bound,0),eq(n,0)),6),(unordered,16),(contradiction,14),
           (eq(role,4),choose(excluded,4,7)),(ne(choose(excluded,1,0),1),7),
           (conflict,8),(eq(permit,0),9),(eq(candidate,0),15),
           (either(floor_bad,unstable),10),(gt(transfer,tv),11),(lt(low(tc,tp),1),12)]
    decision=13
    for cond,out in reversed(tests):decision=choose(cond,out,decision)
    for i,x in enumerate((decision,bc,bp,tc,tp,required,transfer,choose(unordered,0,1))):store(z,i,x)
    jump("endok");g.done()

def gap():
    # Each input is [original upper, optimistic supported ceiling, widths descending].
    b,z=start("gap16")
    size=g.length(b);n=sub(div(size,8),2)
    g.br(either(outside(n,1,1024),ne(mod(size,8),0),ne(g.length(z),32)),("bad",),("setup",b,z,n))
    b,z,n=g.block("setup",[R,W,I])
    base,ceiling=read(b,0),read(b,1)
    cap=mul(n,8*Q)
    bad=either(outside(base,sub(0,cap),cap),outside(ceiling,0,cap))
    delta=add(sub(base,ceiling),mul(8,n))
    g.br(bad,("bad",),("cell",b,z,n,delta,0,0,0,8*Q,0))
    args=[R,W]+[I]*7
    b,z,n,d,i,s,k,prev,holes=g.block("cell",args)
    x=read(b,add(i,2))
    increase=choose(both(gt(x,0),lt(s,add(d,1))),1,0)
    g.br(outside(x,0,prev),("bad",),("test",b,z,n,d,add(i,1),add(s,x),add(k,increase),x,add(holes,choose(gt(x,0),1,0))))
    b,z,n,d,i,s,k,prev,holes=g.block("test",args)
    g.br(lt(i,n),("cell",b,z,n,d,i,s,k,prev,holes),("emit",z,d,s,k,holes))
    z,d,s,k,holes=g.block("emit",[W]+[I]*4)
    for j,x in enumerate((d,s,choose(gt(s,d),k,-1),holes)):store(z,j,x)
    jump("endok");g.done()

def path():
    # For each 24-quote causal prefix, compute signed first passage and ladder reset.
    # The extra bit is accepted only when the legacy code can reproduce the exact pair.
    b,z=start("path16")
    size=g.length(b);n=div(size,200)
    bad=either(outside(n,1,4096),ne(mod(size,200),0),ne(g.length(z),mul(n,56)))
    g.br(bad,("bad",),("record",b,z,n,0))
    args=[R,W,I,I]
    b,z,n,i=g.block("record",args)
    code=read(b,mul(i,25))
    m=read(b,add(mul(i,25),1))
    g.br(either(outside(code,0,3),outside(m,1,100000000)),("bad",),
         ("cell",b,z,n,i,code,m,1,0,0,0,0,0))
    inner=args+[I]*8
    b,z,n,i,code,m,j,first,net,total0,center,repeat=g.block("cell",inner)
    v=read(b,add(add(mul(i,25),j),1))
    g.br(outside(v,1,100000000),("bad",),("update",b,z,n,i,code,m,j,first,net,total0,center,repeat,v))
    b,z,n,i,code,m,j,first,net,total0,center,repeat,v=g.block("update",inner+[I])
    d=mul(10000,sub(v,m))
    negative=lt(d,sub(1,m))
    sign=choose(negative,-1,choose(lt(d,m),0,1))
    f=choose(eq(first,0),sign,first)
    shift=div(sub(d,mul(net,m)),m)
    t=add(total0,high(shift,sub(0,shift)))
    middle=choose(both(ne(f,0),eq(sign,0)),1,center)
    again=choose(both(eq(center,1),eq(sign,f)),1,repeat)
    jump("test",b,z,n,i,code,m,add(j,1),f,add(net,shift),t,middle,again)
    b,z,n,i,code,m,j,first,net,total0,center,repeat=g.block("test",inner)
    g.br(lt(j,24),("cell",b,z,n,i,code,m,j,first,net,total0,center,repeat),
         ("emit",b,z,n,i,code,first,net,total0,repeat))
    b,z,n,i,code,first,net,total0,repeat=g.block("emit",args+[I]*5)
    reset=choose(gt(total0,high(net,sub(0,net))),1,0)
    bit=choose(lt(code,2),choose(eq(first,0),1,0),reset)
    decoded_f=choose(both(lt(code,2),eq(bit,1)),0,sub(mul(2,mod(code,2)),1))
    decoded_r=choose(lt(code,2),0,bit)
    fail=either(ne(decoded_f,first),ne(decoded_r,reset),ne(div(code,2),high(repeat,reset)))
    for k,v in enumerate((first,total0,net,repeat,reset,choose(fail,-1,bit),choose(fail,1,0))):
        store(z,add(mul(i,7),k),v)
    g.br(lt(add(i,1),n),("record",b,z,n,add(i,1)),("endok",))
    g.done()

if __name__=="__main__":route();gap();path()
