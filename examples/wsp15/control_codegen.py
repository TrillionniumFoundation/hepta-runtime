"""Additional HIA kernels for hull exclusion and offline candidate selection."""
import generate as emitter
from generate import R,W,I,Writer,add,sub,mul,div,mod,lt,gt,eq,ne,choose,outside,either,read,store

def lo(a,b):return choose(lt(a,b),a,b)
def hi(a,b):return choose(gt(a,b),a,b)
def envelope():
    # One input = 7 (cL,cU,remainder) + 114*7 (eL,eU) per record.
    # Output = min vertex L, min vertex U, argmin U, logit-hull L, latest vertex L.
    g.read("rd",8)
    g.write(8)
    width=21+114*14
    s=1<<28
    b,z=g.block("entry",[R,W],"envelope",result="u32")
    n=g.length(b)
    bad=either(outside(n,8*width,8*width*64),ne(mod(n,8*width),0),ne(g.length(z),mul(div(n,8*width),40)))
    g.br(bad,("bad",),("record",b,z,div(n,8*width),0))
    args=[R,W]+[I]*2
    b,z,n,row=g.block("record",args)
    g.lines.append("  jump "+g.edge("vertex",b,z,n,row,0,1<<62,1<<62,0))
    vertex=args+[I]*4
    b,z,n,row,t,l,u,k=g.block("vertex",vertex)
    g.lines.append("  jump "+g.edge("cell",b,z,n,row,t,l,u,k,0,0,0,0))
    cell=vertex+[I]*4
    b,z,n,row,t,l,u,k,j,a,c,p=g.block("cell",cell)
    off=mul(row,width)
    h=add(off,mul(j,3))
    q=add(off,add(21,add(mul(t,14),mul(2,j))))
    cl=read(b,h)
    cu=read(b,add(h,1))
    rem=read(b,add(h,2))
    el=read(b,q)
    eu=read(b,add(q,1))
    bad=either(outside(cl,-8*s,8*s),outside(cu,cl,8*s),outside(rem,0,s),outside(el,0,s),outside(eu,el,s))
    al=mul(cl,choose(lt(cl,0),eu,el))
    au=mul(cu,choose(lt(cu,0),el,eu))
    g.br(bad,("bad",),("step",b,z,n,row,t,l,u,k,add(j,1),add(a,al),add(c,au),add(p,mul(hi(cu,0),rem))))
    b,z,n,row,t,l,u,k,j,a,c,p=g.block("step",cell)
    win=lt(c,u)
    g.br(lt(j,7),("cell",b,z,n,row,t,l,u,k,j,a,c,p),("test",b,z,n,row,add(t,1),lo(l,a),lo(u,c),choose(win,t,k),p,a))
    b,z,n,row,t,l,u,k,p,a=g.block("test",vertex+[I,I])
    g.br(lt(t,114),("vertex",b,z,n,row,t,l,u,k),("emit",b,z,n,row,l,u,k,p,a))
    b,z,n,row,l,u,k,p,a=g.block("emit",args+[I]*5)
    for i,v in enumerate((l,u,k,sub(l,p),a)):store(z,add(mul(row,5),i),v)
    nxt=add(row,1)
    g.br(lt(nxt,n),("record",b,z,n,nxt),("endok",))
    g.done()

def selector():
    # 1-256 contiguous proposals, 24 scenarios each. Index 0 keeps the original.
    # Q32 lower improvements in NLL, realized cash, NDU. Require full evidence.
    g.read("rd",8)
    b,=g.block("entry",[R],"selector",result="u32",effects="read,trap")
    n=g.length(b)
    bad=either(outside(n,24*40,24*40*256),ne(mod(n,24*40),0))
    g.br(bad,("bad",),("proposal",b,div(n,24*40),0,0,0))
    a=[R]+[I]*4
    b,n,j,best,score=g.block("proposal",a)
    g.lines.append("  jump "+g.edge("cell",b,n,j,best,score,0,1<<60,1))
    b,n,j,best,score,i,worst,passflag=g.block("cell",a+[I]*3)
    off=mul(add(mul(24,j),i),5)
    idx,loss,cash,ndu,complete=[read(b,add(off,p))for p in range(5)]
    bad=either(ne(idx,i),*(outside(v,-(1<<60),1<<60)for v in (loss,cash,ndu)),outside(complete,0,1))
    fail=either(lt(loss,1),lt(cash,0),lt(ndu,1),eq(complete,0))
    g.br(bad,("bad",),("step",b,n,j,best,score,add(i,1),lo(worst,ndu),choose(fail,0,passflag)))
    b,n,j,best,score,i,worst,passflag=g.block("step",a+[I]*3)
    new=gt(choose(eq(passflag,1),worst,0),score)
    g.br(lt(i,24),("cell",b,n,j,best,score,i,worst,passflag),
         ("compare",b,n,add(j,1),choose(new,add(j,1),best),choose(new,worst,score)))
    b,n,j,best,score=g.block("compare",a)
    g.br(lt(j,n),("proposal",b,n,j,best,score),("done",best))
    best,=g.block("done",[I])
    g.ret(g.cast(best,"u32"))
    g.status("bad",257)
    g.lines.append("end")
    (emitter.D/"selector.hepta").write_text("\n".join(g.lines)+"\n")

if __name__=="__main__":
    for source in (envelope,selector):
        emitter.g=g=Writer(source.__name__)
        source()
