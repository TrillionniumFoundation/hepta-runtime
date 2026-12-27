"""Subprocess-only synthetic FP32 execution probe on x86_64."""
from build_flush import ROOT,verify,need,sha
import ctypes as c
from pathlib import Path
from struct import pack,unpack
import json,sys

W=c.c_uint32


def bits(x):
    return unpack('<I',pack('<f',float(x)))[0]


def cases():
    a=2.**-126
    s=2.**-149
    return {
        'input':([2.**126],1.,1,[s]),
        'parameter':([s],1.,23,[2.**126]),
        'hidden':([a],2.**126,126,[2.**-23]),
        'cancellation':([a+s,-a,a],1.,23,[1.,1.,1.]),
        'conservative':([a+s],1.,1,[1.]),
        'safe':([1.,2.],8.,1,[1.,-.25]),
        'least_normal':([1.],1.,1,[a]),
    }


def run(folder):
    lib=folder/'group.so'
    rec=json.loads((folder/'group.json').read_bytes())
    need(sha(lib.read_bytes())==rec['binary'] and sha((ROOT/'group.c').read_bytes())==rec['source'],'lib')
    kernel=c.CDLL(str(lib)).gf_sse
    p=c.POINTER(W)
    kernel.argtypes=[p,c.c_size_t,W,p,p]
    kernel.restype=c.c_int
    def side(a,b,x):
        src=(W*len(a))(*map(bits,a))
        vals=(W*len(x))(*map(bits,x))
        out=(W*8)()
        rc=kernel(src,len(src),bits(b),vals,out)
        need(rc==0,f'MXCSR support or restore failed {rc}')
        return list(zip(out[0::2],out[1::2]))
    result={}
    for name,(a,b,k,x) in cases().items():
        left=side(a,b,x)
        right=side([z*2.**k for z in a],b*2.**-k,x)
        mismatch=[i*4+j for i,v in enumerate(left) for j,w in enumerate(right) if v[1]!=w[1]]
        need(left[0][1]==right[0][1],'gradual baseline')
        result[name]=dict(old=left,new=right,pairs=len(mismatch),which=mismatch)
    return result


if __name__=='__main__':
    print(json.dumps(run(Path(sys.argv[1]).resolve() if len(sys.argv)>1 else ROOT),sort_keys=True))
