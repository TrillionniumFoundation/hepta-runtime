"""Compile the optional C11 host header. No input to the compiler is user data."""
from pathlib import Path
import ctypes as ct
import json
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import guard
import probe
import study

HEADER=Path(__file__).with_name('guard.h')
WRAP="""
#include "guard.h"
int encode_row(const void *x, int bytes, int64_t *out){
    cg_encoded v;
    if(cg_encode(x,bytes,&v)) return -2;
    for(int j=0;j<7;j++) out[j]=v.n[j];
    out[7]=v.tv;
    return 0;
}
int score_row(const void *x, int bytes, const int64_t *q, const int64_t *b){
    return bytes==4?cg_fast32(x,q,b):cg_fast64(x,q,b);
}
"""
I64=ct.c_int64
SIGNATURES={k:n for k,n in guard.EXPORTS.items() if k in ('cg_edge','cg_box','cg_winner')}

def bridge(path,ops,library):
    source=WRAP
    if library is None:
        for key,n in SIGNATURES.items():
            args=','.join(f'int64_t z{i}' for i in range(n))
            argnames=','.join(f'z{i}' for i in range(n))
            source+=f'int64_t (*callback_{key})({args});\n'
            source+=f'int64_t {key}({args}){{return callback_{key}({argnames});}}\n'
    c=path/'host.c'
    target=path/'host.so'
    c.write_text(source)
    command=['cc','-std=c11','-Wall','-Wextra','-Werror','-pedantic','-O2','-fPIC','-shared',
             '-I',str(HEADER.parent),str(c),'-o',str(target)]
    if library is not None:
        command.append(str(library.resolve()))
    subprocess.run(command,check=True,timeout=60)
    host=ct.CDLL(str(target))
    host.keep=[]
    if library is None:
        for key,n in SIGNATURES.items():
            fn=ct.CFUNCTYPE(I64,*[I64]*n)(getattr(ops,key[3:]))
            host.keep.append(fn)
            ct.c_void_p.in_dll(host,'callback_'+key).value=ct.cast(fn,ct.c_void_p).value
    host.encode_row.argtypes=[ct.c_char_p,ct.c_int,ct.POINTER(I64)]
    host.score_row.argtypes=[ct.c_char_p,ct.c_int,ct.POINTER(I64),ct.POINTER(I64)]
    host.encode_row.restype=host.score_row.restype=ct.c_int
    return host

def run(ops,host):
    rng=random.Random(study.SEED)
    words=(I64*8)()
    cases=0
    rejected=0
    seen=[]
    for size,key,f in [(4,'I','f'),(8,'Q','d')]:
        for _ in range(1024):
            vals=[]
            while len(vals)<7:
                bits=rng.getrandbits(8*size-1)
                if bits<(0x7f800000 if size==4 else 0x7ff0000000000000):
                    vals.append(bits)
            blob=struct.pack('<7'+key,*vals)
            nums,den=guard.ratios(blob)
            n,rems=guard.encode(nums,den,guard.D)
            tv=(sum(max(x,0) for x in rems)*guard.K+den-1)//den
            guard.check(host.encode_row(blob,size,words)==0 and list(words)==n+[tv],'C normalization')
            cases+=1
        for row in ([0.]*7,[-1.]+[1.]*6,[float('nan')]+[0.]*6,[float('inf')]*7):
            guard.check(host.encode_row(study.fp(row,f),size,words)==-2,'C rejected malformed')
            rejected+=1
    solver=study.memory.interpreter()
    for name,records in study.examples():
        plan=study.adapter.adapt(solver,records)
        gate=guard.Gate(ops,plan)
        q,b=[(I64*49)(*sum(plan[attr],[])) for attr in ('q','bound')]
        for key,row in study.cases(study.truth(records)):
            if not isinstance(row,bytes):
                continue
            c=host.score_row(row,len(row)//7,q,b)
            guard.check(c==gate.fast(row),'C gate')
            seen.append(c)
        q[0]-=1
        guard.check(host.score_row(study.fp([1.]*7,'d'),8,q,b)==-2,'C mass')
        rejected+=1
    return dict(header=guard.sha256(HEADER.read_bytes()).hexdigest(),
                code=guard.sha256(Path(__file__).read_bytes()).hexdigest(),normalizations=cases,
                cross_checked=len(seen),abstained=seen.count(-1),rejected=rejected,
                decisions=guard.sha256(guard.pack(seen)).hexdigest())

def main(native):
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)
        if native:
            ops,proof=guard.compile_kernel(path)
            return dict(compiler=proof,checks=run(ops,bridge(path,ops,path/'guard.so')))
        ops=probe.local()
        return dict(checks=run(ops,bridge(path,ops,None)))

if __name__=='__main__':
    print(json.dumps(main('--native' in sys.argv),sort_keys=True))
