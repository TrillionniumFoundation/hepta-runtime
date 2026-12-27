"""Hand-built two-member ABI example. Python standard library only."""
from pathlib import Path
import ctypes as C
import hashlib
from struct import pack,unpack_from
import argparse


def run(lib,digest):
    if hashlib.sha256(lib.read_bytes()).hexdigest()!=digest:
        raise ValueError('wrong library')
    fn=C.CDLL(str(lib.resolve())).strict_order
    fn.restype=C.c_uint64
    fn.argtypes=[C.c_void_p,C.c_uint64]*5
    # {"\u03b1":9, "z":[2,1]}
    piece=b'"\\u03b1":9'
    last=b'"z":[2,1]'
    raw=b'{'+piece+b', '+last+b'}'
    a=1
    b=a+len(piece)+2
    obs=pack('<4I',0x53504e31,2,len(raw),a)
    obs+=pack('<10I',a,a+8,a+8,a+9,b-2,b-2,b,3,96,2)
    obs+=pack('<10I',b,b+3,b+3,b+4,len(raw)-1,len(raw)-1,len(raw),7,98,1)
    obs+=b'\xce\xb1z'
    target=pack('<8I',0x4f524431,2,7,32,1,3,33,2)+b'z\xce\xb1'
    work=C.create_string_buffer(11)
    out=C.create_string_buffer(len(raw))
    rc=fn(raw,len(raw),obs,len(obs),target,len(target),work,len(work),out,len(out))
    if rc or out.raw!=b'{'+last+b', '+piece+b'}' or unpack_from('<2I',work.raw)!=(1,0):
        raise ValueError('wrong direct output',rc)
    # Mismatched decoded source key. The output must not be touched.
    old=out.raw
    forged=obs[:-1]+b'q'
    rc=fn(raw,len(raw),forged,len(forged),target,len(target),work,len(work),out,len(out))
    if rc!=13 or out.raw!=old:
        raise ValueError('wrong metadata handling',rc)
    return dict(success=1,refusal=rc,unchanged=True)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('library',type=Path)
    p.add_argument('expected')
    a=p.parse_args()
    print(run(a.library,a.expected))
