"""Host-side batched replay of the same HIA image, with a C11 traversal shim."""
from array import array
from pathlib import Path
import ctypes,subprocess,tempfile,json,os
from contextlib import contextmanager
from core import HERE,ABI,sha,native,require,P,R
from bench import dual,synthetic,sample

I=ctypes.c_int64
A=ctypes.POINTER(I)


class API(ctypes.Structure):
    _fields_=[(key,ctypes.CFUNCTYPE(I,*([I]*n))) for key,n in ABI.items()]


def parse(seal,raw):
    require(type(raw) is bytes and 0<len(raw)<=8192 and sha(raw)==seal.digest,'binding')
    k,ok,a,b=json.loads(raw)
    require(k==seal.context and type(ok) is int and ok==seal.eligible and ok in (0,1),'input identity')
    require(all(type(side) is list and all(type(row) is list and len(row)==3 and
         all(type(v) is int for v in row) for row in side) for side in (a,b)),'typed triple')
    return ok,a,b


def encode_raw(rows):
    data=array('q')
    for a,b,ok,x,y in rows:
        data.extend([a,b,len(x),len(y),ok])
        for item in (x,y):
            for atom in item:
                data.extend(atom)
    return data


class Batch:
    def __init__(self,ops,lib):
        self.fns=API(*(fn(('tv_'+key,ops)) for key,fn in API._fields_))
        self.handle=ops
        self.shim=ctypes.CDLL(str(lib))
        self.entry=self.shim.tv_batch
        self.entry.argtypes=[ctypes.POINTER(API),A,ctypes.c_size_t,A,ctypes.c_size_t]
        self.entry.restype=ctypes.c_int

    def kernel(self,stream,n):
        require(type(n) is int and 0<n<=65536 and type(stream) is array and stream.typecode=='q'
                and stream.itemsize==8 and len(stream)<=329*n+64,'buffer')
        data=(I*len(stream)).from_buffer(stream)
        output=array('q',[0])*(11*n)
        values=(I*len(output)).from_buffer(output)
        status=self.entry(ctypes.byref(self.fns),data,len(stream),values,len(output))
        require(status==0,'stream '+str(status))
        return output

    @staticmethod
    def decode(raw):
        return [dict(mask=raw[i],knots=raw[i+1],gain=raw[i+2:i+5].tolist(),
                bounds=[raw[j:j+2].tolist() for j in (i+5,i+7,i+9)]) for i in range(0,len(raw),11)]

    def prepare(self,packets):
        return encode_raw((seal.count_a,seal.count_b,*parse(seal,raw)) for seal,raw in packets)

    def run(self,packets):
        return self.decode(self.kernel(self.prepare(packets),len(packets)))


@contextmanager
def build(ops):
    with tempfile.TemporaryDirectory(dir=HERE,prefix='shim-') as d:
        lib=Path(d)/'loop.so'
        opts=['-std=c11','-fPIC','-O3','-Wall','-Wextra','-Werror','-shared']
        subprocess.run([os.environ.get('CC','cc'),*opts,str(HERE/'batch.c'),'-o',str(lib)],check=True)
        yield Batch(ops,lib),sha(lib.read_bytes())


def guards(batch):
    cases=list(synthetic())+sample()
    stream=encode_raw((len(x),len(y),ok,x,y) for i,ok,x,y in cases)
    expected=[dual(x,y,ok) for i,ok,x,y in cases]
    require(batch.decode(batch.kernel(stream,len(cases)))==expected,'loop coverage')
    raw=encode_raw([(1,1,1,[[0,1,P]],[[0,1,P]])])
    bad=[raw[:i] for i in range(len(raw))]+[raw+array('q',[0])]
    for i,wrong in ((0,2),(1,2),(2,-1),(3,55),(4,-1),(5,-2*R-1),(6,8),(7,P-1),(8,2*R+1),(9,0),(10,-1),
                    (10,2**63-1),(2,-2**63)):
        data=raw[:]
        data[i]=wrong
        bad.append(data)
    for data in bad:
        try:
            batch.kernel(data,1)
        except ValueError:
            continue
        raise ValueError('invalid stream accepted')
    return dict(checked=len(cases),rejected=len(bad))


if __name__=='__main__':
    ops=native(HERE,json.loads((HERE/'hia.json').read_bytes())['image'])
    with build(ops) as (batch,info):
        print(guards(batch),info)
