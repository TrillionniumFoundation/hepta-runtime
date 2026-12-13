"""Generate seven HIA Core v8 programs using the adjacent WSP15 assembler writer."""
import sys
from pathlib import Path
D=Path(__file__).resolve().parent
sys.path.insert(0,str(D.parent/"wsp15"))
import generate as em
from generate import Writer,R,W,I,add,sub,mul,div,mod,lt,gt,eq,ne,choose,outside,either,read,store
em.D=D/"code"
H,P,C,L,Q=2**24,2**26,2**20,2**14,2**32

def begin(name,swap=False):
    global g
    em.g=g=Writer(name)
    g.lines[0]=f"hia-asm.v1 hepta.hia.program.v8 wsp16_{name}"
    g.read("rd",8)
    if swap:g.read("old",8,W)
    g.write(8)

def nextblock(name,*args):
    g.lines.append("  jump "+g.edge(name,*args))

def low(a,b):return choose(lt(a,b),a,b)
def high(a,b):return choose(gt(a,b),a,b)
def clip(a):return low(high(a,-4*Q),4*Q)
def total(a):
    s=0
    for x in a:s=add(s,x)
    return s

def even(name,scale):
    # Symmetric nearest integer. All callers exclude INT64_MIN.
    x,=g.block("entry",[I],name,effects="trap")
    y=high(sub(0,x),x)
    q,r=div(y,scale),mod(y,scale)
    tie=choose(eq(r,scale//2),mod(q,2),0)
    a=add(q,choose(gt(r,scale//2),1,tie))
    g.ret(choose(lt(x,0),sub(0,a),a))

def checklaw(b,start,scale):
    words=[read(b,start+i) for i in range(8)]
    return either(ne(total(words),scale),*(outside(x,0,scale) for x in words))

def cuts():
    begin("cuts")
    even("rne",P)
    # Encoded predicate. Increasing iff u >= k, decreasing iff u < -k.
    # Same-sign endpoints get a sentinel. No division by zero on speculative paths.
    a,d=g.block("entry",[I,I],"cut",effects="trap")
    den=high(1,high(sub(a,d),sub(d,a)))
    up=add(1,div(mul(sub(0,a),L),den))
    down=sub(0,div(add(mul(a,L),sub(den,1)),den))
    g.ret(choose(gt(a,0),choose(gt(d,0),-L-1,down),choose(gt(d,0),up,L+1)))
    b,z=g.block("entry",[R,W],"cuts",result="u32")
    n=g.length(b)
    rows=div(sub(n,128),168)
    bad=either(outside(rows,1,4096),ne(mod(sub(n,128),168),0),ne(g.length(z),mul(rows,72)))
    g.br(bad,("bad",),("check",b,z,rows))
    b,z,n=g.block("check",[R,W,I])
    g.br(either(checklaw(b,0,C),checklaw(b,8,C)),("bad",),("row",b,z,n,0))
    args=[R,W,I,I]
    b,z,n,i=g.block("row",args)
    nextblock("cell",b,z,n,i,0,0,0,0,0,0,0,0,-5*H,5*H)
    inner=args+[I]*10
    b,z,n,i,j,s,xc,xp,ac,ap,bc,bp,lc,lp=g.block("cell",inner)
    k=add(add(16,mul(i,21)),j)
    c,p,v=[read(b,add(k,h)) for h in (0,7,14)]
    a,d=read(b,add(j,1)),read(b,add(j,9))
    bad=either(outside(c,lc,5*H),outside(p,-5*H,lp),outside(v,0,P),gt(add(s,v),P))
    sums=[add(x,mul(y,vv)) for x,y,vv in ((xc,c,v),(xp,p,v),(ac,c,a),(ap,p,a),(bc,c,d),(bp,p,d))]
    g.br(bad,("bad",),("step",b,z,n,i,add(j,1),add(s,v),*sums,c,p))
    b,z,n,i,j,s,*rest=g.block("step",inner)
    g.br(lt(j,7),("cell",b,z,n,i,j,s,*rest),("test",b,z,n,i,s,*rest))
    b,z,n,i,s,xc,xp,ac,ap,bc,bp,lc,lp=g.block("test",args+[I]*9)
    off=add(16,mul(i,21))
    rc,rp=g.call("rne",xc),g.call("rne",xp)
    def margins(alpha,ca,pa):
        def pair(x,y):
            c,p=add(mul(alpha,x),ca),add(mul(alpha,y),pa)
            return c,p,sub(p,c)
        cc,_,cp=pair(lc,lp)
        _,pp,pc=pair(read(b,off),read(b,add(off,7)))
        return (*pair(rc,rp),cc,cp,pp,pc)
    left,right=margins(read(b,0),ac,ap),margins(read(b,8),bc,bp)
    vals=[rc,rp]+[g.call("cut",a,d)for a,d in zip(left,right)]
    g.br(ne(s,P),("bad",),("output",b,z,n,i,*vals))
    b,z,n,i,*vals=g.block("output",args+[I]*9)
    for j,v in enumerate(vals):store(z,add(mul(i,9),j),v)
    g.br(lt(add(i,1),n),("row",b,z,n,add(i,1)),("endok",))
    g.done()

def patch():
    # Compare-before-write guarantees that no checked failure can leave a partial edit.
    begin("patch",True)
    b,z=g.block("entry",[R,W],"patch",result="u32")
    g.br(either(ne(g.length(b),160),ne(g.length(z),64)),("bad",),("header",b,z))
    b,z=g.block("header",[R,W])
    u,v,budget,tag=[read(b,i)for i in range(16,20)]
    bad=either(checklaw(b,0,C),checklaw(b,8,C),outside(u,0,L),outside(v,0,L),
               outside(budget,0,8),ne(tag,1601))
    g.br(bad,("bad",),("validate",b,z,u,v,0,budget))
    args=[R,W,I,I,I,I]
    b,z,u,v,i,rem=g.block("validate",args)
    def blend(b,i,u):
        return add(mul(read(b,i),sub(L,u)),mul(read(b,add(i,8)),u))
    a,d=blend(b,i,u),blend(b,i,v)
    rem=sub(rem,choose(ne(a,d),1,0))
    g.br(either(ne(a,g.call("old",z,i)),lt(rem,0)),("bad",),("check",b,z,u,v,add(i,1),rem))
    b,z,u,v,i,rem=g.block("check",args)
    g.br(lt(i,8),("validate",b,z,u,v,i,rem),("apply",b,z,v,0))
    b,z,v,i=g.block("apply",[R,W,I,I])
    store(z,i,blend(b,i,v))
    g.br(lt(add(i,1),8),("apply",b,z,v,add(i,1)),("endok",))
    g.done()

def action():
    begin("action")
    b,z=g.block("entry",[R,W],"action",result="u32")
    n=g.length(b);rows=div(sub(n,64),256)
    bad=either(outside(rows,4,4096-4),ne(mod(sub(n,64),1024),0),ne(g.length(z),mul(rows,16)))
    g.br(bad,("bad",),("check",b,z,rows))
    b,z,n=g.block("check",[R,W,I])
    g.br(checklaw(b,0,C*L),("bad",),("slot",b,z,n,0,2))
    args=[R,W,I,I,I]
    b,z,n,i,r=g.block("slot",args)
    # Unobserved slots use two exact WAIT rows. Expired rights cannot trade.
    k=add(8,mul(add(mul(2,i),high(0,sub(r,1))),16))
    nextblock("cell",b,z,n,i,r,k,0,0,0)
    b,z,n,i,r,k,j,c,p=g.block("cell",args+[I]*4)
    wc=read(b,j)
    hc,hp=read(b,add(k,j)),read(b,add(k,add(j,8)))
    bad=either(outside(hc,-5*H,5*H),outside(hp,-5*H,5*H))
    g.br(bad,("bad",),("test",b,z,n,i,r,k,add(j,1),add(c,mul(hc,wc)),add(p,mul(hp,wc))))
    b,z,n,i,r,k,j,c,p=g.block("test",args+[I]*4)
    g.br(lt(j,8),("cell",b,z,n,i,r,k,j,c,p),("emit",b,z,n,i,r,c,p))
    b,z,n,i,r,c,p=g.block("emit",args+[I,I])
    take=choose(either(eq(r,0),lt(high(c,p),1)),0,1)
    store(z,mul(i,2),mul(take,choose(gt(p,c),-1,1)))
    store(z,add(mul(i,2),1),r)
    nxt=add(i,1)
    g.br(lt(nxt,n),("slot",b,z,n,nxt,choose(eq(mod(nxt,4),0),2,sub(r,take))),("endok",))
    g.done()
MISS=-(2**62)

def settle():
    # Four chronological triples [action, call reward, put reward]. No supplied utility.
    begin("settle")
    even("discount",16)
    b,z=g.block("entry",[R,W],"settle",result="u32")
    size=g.length(b);rows=div(size,96)
    bad=either(outside(rows,1,10000),ne(mod(size,96),0),ne(g.length(z),mul(rows,32)))
    g.br(bad,("bad",),("episode",b,z,rows,0))
    args=[R,W,I,I]
    b,z,n,i=g.block("episode",args)
    nextblock("step",b,z,n,i,3,0,0,0,0,0)
    inner=args+[I]*6
    b,z,n,i,j,used,cash,miss,lb,ub=g.block("step",inner)
    k=mul(add(mul(i,4),j),3)
    a,c,p=[read(b,add(k,h))for h in range(3)]
    new=add(used,choose(eq(a,0),0,1))
    def invalid(x):return g.op("bool.and",ne(x,MISS),outside(x,-128*Q,128*Q),t="bool")
    bad=either(outside(a,-1,1),gt(new,2),invalid(c),invalid(p),ne(choose(eq(c,MISS),1,0),choose(eq(p,MISS),1,0)))
    g.br(bad,("bad",),("fold",b,z,n,i,j,new,cash,miss,lb,ub,choose(eq(a,0),0,choose(gt(a,0),c,p))))
    b,z,n,i,j,used,cash,miss,lb,ub,r=g.block("fold",inner+[I])
    unknown=eq(r,MISS)
    reward=choose(unknown,0,r)
    def score(u,worst):
        return choose(unknown,worst,clip(add(reward,g.call("discount",mul(15,u)))))
    nextblock("test",b,z,n,i,sub(j,1),used,add(cash,reward),add(miss,choose(unknown,1,0)),score(lb,-4*Q),score(ub,4*Q))
    b,z,n,i,j,used,cash,miss,lb,ub=g.block("test",inner)
    g.br(lt(j,0),("emit",b,z,n,i,cash,miss,lb,ub),("step",b,z,n,i,j,used,cash,miss,lb,ub))
    b,z,n,i,*vals=g.block("emit",args+[I]*4)
    for k,v in enumerate(vals):store(z,add(mul(i,4),k),v)
    g.br(lt(add(i,1),n),("episode",b,z,n,add(i,1)),("endok",))
    g.done()

def risk():
    # 12 scenarios x 3 outcomes. Delete at most two UTC dates per outcome.
    begin("risk")
    b,z=g.block("entry",[R,W],"risk",result="u32")
    size=g.length(b);rows=div(size,36*16)
    bad=either(outside(rows,1,1024),ne(mod(size,36*16),0),ne(g.length(z),36*24))
    g.br(bad,("bad",),("series",b,z,rows,0))
    args=[R,W,I,I]
    b,z,n,i=g.block("series",args)
    nextblock("episode",b,z,n,i,0,0,0,0,0,0,0)
    inner=args+[I]*7
    b,z,n,i,j,prev,days,day,s,x,y=g.block("episode",inner)
    k=mul(add(mul(i,n),j),2)
    date,v=read(b,k),read(b,add(k,1))
    bad=either(outside(date,high(prev,1),10**7),outside(v,-256*Q,256*Q))
    g.br(bad,("bad",),("acc",b,z,n,i,j,prev,days,day,s,x,y,date,v))
    b,z,n,i,j,prev,days,day,s,x,y,date,v=g.block("acc",inner+[I]*2)
    fresh=ne(prev,date)
    def top(x,y,t):return high(x,t),high(y,low(x,t))
    u,w=top(x,y,day)
    nextblock("test",b,z,n,i,add(j,1),date,add(days,choose(fresh,1,0)),add(v,choose(fresh,0,day)),
              add(s,v),choose(fresh,u,x),choose(fresh,w,y))
    b,z,n,i,j,prev,days,day,s,x,y=g.block("test",inner)
    g.br(lt(j,n),("episode",b,z,n,i,j,prev,days,day,s,x,y),("emit",b,z,n,i,days,day,s,x,y))
    b,z,n,i,days,day,s,x,y=g.block("emit",args+[I]*5)
    u,w=top(x,y,day)
    for k,v in enumerate((s,sub(s,add(u,w)),days)):store(z,add(mul(i,3),k),v)
    g.br(lt(add(i,1),36),("series",b,z,n,add(i,1)),("endok",))
    g.done()

def choose16():
    # Require both directions operational, >=90% two-sided reachability, full payment
    # support and strictly positive robust cash, utility and paired utility gain.
    # Also expose an ungated development argmax for diagnosis. Index -1 means none.
    begin("choose16")
    b,z=g.block("entry",[R,W],"choose16",result="u32")
    size=g.length(b);rows=div(size,9*8)
    bad=either(outside(rows,1,14000),ne(mod(size,9*8),0),ne(g.length(z),32))
    g.br(bad,("bad",),("row",b,z,rows,0,-1,-(1<<61),-1,-(1<<61)))
    args=[R,W]+[I]*6
    b,z,n,i,win,score,diag,raw=g.block("row",args)
    ep,reach,observed,call,put,missing,cash,u,d=[read(b,add(mul(i,9),h))for h in range(9)]
    bad=either(outside(ep,1,1024),outside(observed,1,mul(8,ep)),outside(reach,0,observed),
               outside(call,0,mul(2,ep)),outside(put,0,mul(2,ep)),gt(add(call,put),mul(2,ep)),
               outside(missing,0,mul(24,ep)),*(outside(v,-(1<<60),1<<60)for v in (cash,u,d)))
    g.br(bad,("bad",),("test",b,z,n,i,win,score,diag,raw,ep,reach,observed,call,put,missing,cash,u,d))
    b,z,n,i,win,score,diag,raw,ep,reach,observed,call,put,missing,cash,u,d=g.block("test",args+[I]*9)
    fail=either(lt(mul(reach,10),mul(observed,9)),eq(call,0),eq(put,0))
    reject=either(fail,gt(missing,0),lt(low(cash,low(u,d)),add(1,mul(8,ep))))
    a=gt(choose(reject,-(1<<61),u),score)
    c=gt(choose(fail,-(1<<61),u),raw)
    nextblock("step",b,z,n,add(i,1),choose(a,i,win),choose(a,u,score),choose(c,i,diag),choose(c,u,raw))
    b,z,n,i,win,score,diag,raw=g.block("step",args)
    g.br(lt(i,n),("row",b,z,n,i,win,score,diag,raw),("emit",z,win,score,diag,raw))
    z,*vals=g.block("emit",[W]+[I]*4)
    for k,v in enumerate(vals):store(z,k,v)
    nextblock("endok")
    g.done()

def witness():
    # Up to 16 signed constraints [strict, multiplier, 8 signed coefficients].
    # A closed proof has positive mass on strict premises and every residual <= 0.
    begin("witness")
    b,z=g.block("entry",[R,W],"witness",result="u32")
    size=g.length(b);n=div(size,80)
    bad=either(outside(n,1,16),ne(mod(size,80),0),ne(g.length(z),72))
    g.br(bad,("bad",),("dimension",b,z,n,0))
    args=[R,W,I,I]
    b,z,n,j=g.block("dimension",args)
    nextblock("row",b,z,n,j,0,0,0)
    b,z,n,j,i,x,m=g.block("row",args+[I]*3)
    k=mul(i,10)
    strict=read(b,k)
    weight=read(b,add(k,1))
    coef=read(b,add(k,add(j,2)))
    bad=either(outside(strict,0,1),outside(weight,1,2**31-1),outside(coef,-6*H,6*H))
    g.br(bad,("bad",),("test",b,z,n,j,add(i,1),add(x,mul(weight,coef)),add(m,mul(weight,strict))))
    b,z,n,j,i,x,m=g.block("test",args+[I]*3)
    g.br(lt(i,n),("row",b,z,n,j,i,x,m),("check",b,z,n,j,x,m))
    b,z,n,j,x,m=g.block("check",args+[I]*2)
    g.br(either(gt(x,0),lt(m,1)),("bad",),("emit",b,z,n,j,x,m))
    b,z,n,j,x,m=g.block("emit",args+[I]*2)
    store(z,j,x)
    store(z,8,m)
    g.br(lt(add(j,1),8),("dimension",b,z,n,add(j,1)),("endok",))
    g.done()

if __name__=="__main__":
    cuts();patch();action();settle();risk();choose16();witness()
