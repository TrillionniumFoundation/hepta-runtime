"""Render typed straight-line HIA and small explicit Core functions."""
from pathlib import Path

HEADER='hia-asm.v1 hepta.hia.program.v8 e6_rank_one\nexports(walsh4,certificate,patch_word,rejection)'
NAMED=[f"p{r}_{i}" for r in range(3) for i in range(16)]


class Fn:
    def __init__(self, name, inputs):
        args=",".join(k+":i64" for k in inputs)
        self.lines=[f"fn {name}({args}) -> (i64) effects(trap) entry(entry)",f"block entry({args})"]
        self.consts={}

    def op(self, kind, *args, extra=""):
        name=f"v{len(self.lines)}"
        typ="bool" if kind.startswith(("bool.","compare.")) else "i64"
        self.lines.append(f"  {name}:{typ} = {kind}({','.join(args)}){extra}")
        return name

    def k(self,n):
        if n not in self.consts:
            self.consts[n]=self.op("const",extra=' {"value":%d}'%n)
        return self.consts[n]

    def call(self,n,*args):
        return self.op("call",*args,extra=' {"function":"'+n+'"}')

    def reduce(self, op, arr):
        v=arr[0]
        for x in arr[1:]:
            v=self.op(op,v,x)
        return v

    def all(self,terms):
        return self.reduce("bool.and",terms)

    def sum(self,terms):
        return self.reduce("int.add.wrap",terms)

    def test(self,kind,a,b):
        return self.op("compare."+kind,a,b)

    def between(self,a,l,h):
        return self.all([self.test('ge',a,self.k(l)),self.test('le',a,self.k(h))])

    def select(self,*args):
        return self.op("select",*args)

    def end(self,v):
        return "\n".join(self.lines+["  ret("+v+")","end"])


def walsh():
    x=[f"r{i}" for i in range(64)]
    f=Fn("walsh4",["block_id",*x])
    valid=[f.between("block_id",0,15)]+[f.between(v,-768000,768000) for v in x]
    # fold the 16 high-bit groups according to the high bits of the column.
    signs={}
    for i in range(1,16):
        bit=i & -i
        signs[i]=(f.test('ne',f.op('bit.and','block_id',f.k(bit)),f.k(0))
                  if i==bit else f.test('ne',signs[bit],signs[i-bit]))
    s=[]
    for j in range(4):
        terms=[x[j]]
        for i in range(1,16):
            r=x[4*i+j]
            terms.append(f.select(signs[i],f.op('int.sub.wrap',f.k(0),r),r))
        s.append(f.sum(terms))
    packs=[]
    for j in range(4):
        value=f.sum([f.op('int.sub.wrap',f.k(0),r) if (j & i).bit_count()%2 else r
                     for i,r in enumerate(s)])
        v=f.op('int.div.checked',value,f.k(64))
        valid.extend([f.test('eq',f.op('int.mul.wrap',v,f.k(64)),value),
                      f.between(v,-16000,16000)])
        packs.append(f.op('int.mul.wrap',f.sum([v,f.k(16000)]),f.k(1<<(15*j))))
    return f.end(f.select(f.all(valid),f.sum(packs),f.k(-1)))


def lane():
    f=Fn("lane",["page","at"])
    shift=f.op('int.mul.wrap','at',f.k(15))
    raw=f.op("bit.and",f.op("int.shr.checked","page",shift),f.k(32767))
    return f.end(f.op('int.sub.wrap',raw,f.k(16000)))


def check_page():
    f=Fn("page_check",["block_id","p","q","r","pivot","base1","base2"])
    valid=[f.between(w,0,(1<<60)-1) for w in ("p","q","r")]
    squares=[]
    pad=f.test("ge","block_id",f.k(12))
    first_fixed=f.test("eq",f.op("bit.and","block_id",f.k(1)),f.k(0))
    for j in range(4):
        triple=[f.call("lane",k,f.k(j)) for k in ("p","q","r")]
        for value in triple:
            valid.append(f.between(value,-16000,16000))
            squares.append(f.op("int.mul.wrap",value,value))
        for i,p in enumerate(["base1","base2"],1):
            left=f.op("int.mul.wrap","pivot",triple[i])
            right=f.op("int.mul.wrap",p,triple[0])
            valid.append(f.test("eq",left,right))
        protected=f.op("bool.or",pad,first_fixed) if j==0 else pad
        # With nonzero pivot and both cross-products, 0 in the first row
        # forces both other coefficients to be 0 as well.
        valid.append(f.op("bool.or",f.op("bool.not",protected),
                          f.test("eq",triple[0],f.k(0))))
    return f.end(f.select(f.all(valid),f.sum(squares),f.k(1<<35)))


def cert():
    f=Fn("certificate",NAMED)
    pivot=[f.call("lane",f"p{i}_0",f.k(1)) for i in range(3)]
    values=[f.call("page_check",f.k(i),*[f"p{j}_{i}" for j in range(3)],*pivot) for i in range(16)]
    norm=f.sum(values)
    ok=f.all([f.test("ne",pivot[0],f.k(0)),f.between(norm,1,1<<34)])
    return f.end(f.select(ok,norm,f.k(0)))


def word():
    f=Fn("patch_word",["index","readback","parent","reject",*NAMED])
    norm=f.call("certificate",*NAMED)
    valid=[f.test("gt",norm,f.k(0)),f.between("index",0,143),
           f.between("parent",-(1<<40),1<<40),f.between("reject",0,31)]
    # Restrict page and lane before any checked shift or normalization call.
    idx=f.select(valid[1],"index",f.k(0))
    anchor=f.select(valid[2],"parent",f.k(0))
    num=f.op("int.div.checked",idx,f.k(4))
    pos=f.op("bit.and",idx,f.k(3))
    current=f.k(0)
    for j in range(36):
        current=f.select(f.test("eq",num,f.k(j)),f"p{j//12}_{j%12}",current)
    correction=f.op("int.mul.wrap",f.call("lane",current,pos),f.k(1<<20))
    new=f.sum([anchor,correction])
    old_word,new_word=f.call("pack_q40",anchor),f.call("pack_q40",new)
    reverse=f.test("ne","reject",f.k(0))
    expected=f.select(reverse,new_word,old_word)
    result=f.select(reverse,old_word,new_word)
    valid.append(f.test("eq","readback",expected))
    return f.end(f.select(f.all(valid),result,f.k(9221120237041090560)))


def reject():
    f=Fn("rejection",["mismatch","protected_changes","evidence"])
    codes=[f.select(f.test("ne",a,f.k(v)),f.k(k),f.k(0))
           for a,v,k in [("mismatch",0,1),("protected_changes",0,2),("evidence",7,4)]]
    return f.end(f.sum(codes))


def generate():
    pack=(Path(__file__).parent/"pack.inc").read_text().strip()
    return "\n".join([HEADER,pack,walsh(),lane(),check_page(),cert(),word(),reject()])+"\n"


if __name__=="__main__":
    print(generate(),end="")
