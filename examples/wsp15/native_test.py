"""Independent bit, bound and failure-path tests of the HIA x86_64 foreign ABI."""
from pathlib import Path
import ctypes as c, json, math, random, struct, sys
from build import sha, require

def bind(root):
    output={}
    for name in ("accum","locate","project","swap"):
        lib=c.CDLL(str(root/f"libwsp15_{name}.so"))
        fn=getattr(lib,name)
        fn.argtypes=([c.c_void_p,c.c_uint64]*3+[c.c_int64]) if name=="swap" else [c.c_void_p,c.c_uint64]*2
        fn.restype=c.c_uint64
        output[name]=fn
    def call(name,*args):
        keep=[]; packed=[]
        for x in args:
            if isinstance(x,int):packed.append(x);continue
            buf=(c.c_char*len(x)).from_buffer(x) if isinstance(x,bytearray) else x
            keep.append(buf)
            packed.extend([buf,len(x)])
        return output[name](*packed)
    return call

heads=[(2,64,1,0),(4,768,2,66),(1,768,1,1610)]
def words(v):return struct.pack(f'<{len(v)}q',*v)
def unpack(v):return struct.unpack(f'<{len(v)//8}q',v)
def ieee(z,p):
    if z==0:return 0
    a=abs(z); exponent=a.bit_length()-1-p
    shift=a.bit_length()-24
    if shift>0:
        v,r=divmod(a,2**shift)
        v+=int(2*r>2**shift or (2*r==2**shift and v%2==1))
    else:v=a<<(-shift)
    return ((z<0)<<31)+((exponent+126)<<23)+v

def verify(root):
    call=bind(root)
    rng=random.Random(4921143)
    results={"seed":4921143}
    def val():
        if rng.randrange(8)==0:return 0
        return (-1 if rng.randrange(2) else 1)*rng.randint(1<<23,(1<<24)-1)*(1<<rng.randint(0,28))
    cases=0
    for count in (1,2,13,64):
        blocks=[[val()for _ in range(2379)]for _ in range(count)]
        if count==64:
            for row in blocks:
                row[66:69]=[(2**24-1)<<28,0,2**23]
                row[1602]=(2**24-1)<<28
        sample=b''.join(struct.pack('<2379f',*(x/2**55 for x in line))for line in blocks)
        out=bytearray(3968*16)
        require(call("accum",sample,out)==0,"accum")
        data=unpack(out)
        it=iter(data)
        for m,d,r,k in heads:
            for i in range(m):
                for j in range(d):
                    actual=next(it)+(next(it)<<52)
                    expected=sum(x[k+t*d+j]*x[k+r*d+i*r+t]for t in range(r)for x in blocks)
                    require(actual==expected,("exact",i,j,actual,expected))
                    cases+=1
    results["exact_product_sums"]=cases
    for v in (0x7fc00000,0x7f800000,0x40800000,1,0x3e000000):
        out=bytearray(3968*16)
        bad=sample[:-4]+struct.pack("<I",v)
        require(call("accum",bad,out)!=0 and not any(out),"late invalid")
    results["invalid_model_rejections"]=5
    n=0
    for i in range(50):
        inputs=[]; expected=[]
        for m,d,r,k in heads:
            p=rng.randint(31,68)
            u=[rng.randint(-2**29,2**29) for _ in range(m*r)]
            w=[rng.randint(1-2**30,2**30-1)for _ in range(m*d)]
            if i==0:
                u=[2**29]*(m*r); w=[2**30-1]*(m*d)
            if i==1:
                u=[1]+[0]*(m*r-1); w[:8]=[0,-1,1,2**24+1,2**24+3,-(2**24+1),2**25-1,1<<29]
            inputs.extend([p]+u+w)
            for t in range(r):
                for j in range(d):
                    total=sum(u[q*r+t]*w[q*d+j]for q in range(m))
                    expected.append(ieee(total,p+24))
            expected.extend(ieee(v,34)for v in u)
        out=bytearray(9516)
        require(call("project",words(inputs),out)==0,"projection")
        require(out==struct.pack("<2379I",*expected),"rounding")
        n+=len(expected)
    results["projected_f32_words"]=n
    for idx,value in [(0,30),(1,2**29+1),(3,2**30),(-1,-2**30)]:
        q=inputs[:];q[idx]=value
        require(call("project",words(q),out)!=0,"projection bounds")
    results["invalid_projection_rejections"]=4
    for n in [1,64,768,3072]:
        pairs=[rng.randint(-2**55,2**55)for _ in range(n*2)]
        expected=max((abs(x-y),-i)for i,(x,y)in enumerate(zip(pairs[::2],pairs[1::2])))
        z=bytearray(16)
        require(call("locate",words(pairs),z)==0 and unpack(z)==(-expected[1],expected[0]),"locate")
    results["locate_shapes"]=4
    old=bytes(472)+struct.pack("<2379f",*[.001]*2379)
    body=struct.pack("<2379f",*[.002]*2379)
    shadow=bytearray(old)
    require(call("swap",old,body,shadow,2378)!=0 and shadow==old,"budget")
    require(call("swap",old,body[:-4]+struct.pack("<f",math.inf),shadow,2379)!=0 and shadow==old,"late target")
    for i in [7,472,9979]:
        shadow[i]^=1
        prior=bytes(shadow)
        require(call("swap",old,body,shadow,2379)!=0 and shadow==prior,"stale")
        shadow[i]^=1
    require(call("swap",old,body,shadow,2379)==0 and shadow==bytes(472)+body,"forward")
    require(call("swap",bytes(shadow),old[472:],shadow,2379)==0 and shadow==old,"rollback")
    results.update(swap_rejections=5,swap_roundtrip=True)
    selector=c.CDLL(str(root/'libwsp15_selector.so')).selector
    selector.argtypes=[c.c_void_p,c.c_uint64]
    selector.restype=c.c_uint64
    def assess(rows):
        data=words(rows)
        return selector(data,len(data))
    def offer(delta,full=1):
        return [v for i in range(24)for v in (i,1,0,delta,full)]
    require(assess(offer(2)+offer(3)+offer(3))==2,"best worst-case and first tie")
    require(assess(offer(10,0)+offer(1))==2,"missing evidence")
    require(assess(offer(0)+offer(-1))==0,"no net gain")
    require(assess(offer(1)*256)==1 and assess(offer(1)*257)==257,"proposal limit")
    for j,bad,decision in ((-5,0,257),(-4,0,0),(-3,-1,0),(-2,-1,0),(-1,0,0),(-1,2,257)):
        x=offer(12)
        x[j]=bad
        require(assess(x)==decision,"last scenario check")
    require(assess(offer(1)[:-1])==257,"coverage")
    forced=bytearray(old)
    require(call("swap",old,body,forced,2379)==0,"proposal")
    if assess(offer(-3))==0:
        require(call("swap",bytes(forced),old[472:],forced,2379)==0,"triggered undo")
    require(forced==old,"selector failed to roll back")
    results.update(selector_cases=13,selector_rollback=True)
    return results

if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).resolve()),sort_keys=True))
