"""Emit the primary quote rule and both rights conventions."""
from pathlib import Path
import sys
D = Path(__file__).resolve().parent
sys.path.insert(0,str(Path(sys.argv[1]) if len(sys.argv)>1 else D.parents[1]/"wsp15"))
import generate as em
from generate import Writer,R,W,I,add,sub,mul,div,mod,lt,gt,eq,ne,choose,outside,either,read,store
em.D = D/"code"


def jump(name,*args):
    g.lines.append("  jump "+g.edge(name,*args))


def magnitude(x):
    return choose(lt(x,0),sub(0,x),x)


def guard():
    global g
    em.g=g=Writer("guard16")
    g.lines[0]="hia-asm.v1 hepta.hia.program.v8 wsp16_guard16"
    g.read("rd",8)
    g.write(8)
    b,z=g.block("entry",[R,W],"guard16",result="u32")
    size=g.length(b)
    n=div(size,88)
    g.br(either(outside(n,4,4092),ne(mod(n,4),0),ne(mod(size,88),0),ne(g.length(z),mul(n,40))),
         ("bad",),("row",b,z,n,0,0,0,0,0))
    args=[R,W]+[I]*6
    b,z,n,i,*rights=g.block("row",args)
    cells=[read(b,add(mul(i,11),k))for k in range(11)]
    seen,age,n300,n60,gap,late,ambiguous,*actions=cells
    bad=either(outside(seen,0,1),outside(age,0,5000),outside(n300,0,300001),outside(n60,0,n300),
               outside(gap,0,300000),outside(late,0,295001),outside(ambiguous,0,300001),
               *(outside(a,sub(0,seen),seen)for a in actions))
    g.br(bad,("bad",),("execute",b,z,n,i,*rights,*cells))
    b,z,n,i,*data=g.block("execute",args+[I]*11)
    rights=data[:4]
    seen,age,n300,n60,gap,late,ambiguous,*actions=data[4:]
    hold=either(eq(seen,0),gt(age,1000),lt(n300,300),lt(n60,60),gt(gap,5000),gt(ambiguous,0))
    pos=mul(i,5)
    store(z,pos,choose(hold,0,1))
    next_rights=[]
    for k,v in enumerate(rights):
        left=choose(eq(mod(i,4),0),2,v)
        a,d=actions[2*(k%2):2*(k%2)+2]
        original=choose(eq(left,0),0,choose(eq(left,1),a,d))
        sent=choose(hold,0,original)
        next_rights.append(sub(left,magnitude(sent if k<2 else original)))
        store(z,add(pos,k+1),sent)
    g.br(lt(add(i,1),n),("row",b,z,n,add(i,1),*next_rights),("endok",))
    g.done()


if __name__=="__main__":
    guard()
