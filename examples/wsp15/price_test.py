"""Fresh buffers, including boundary exponents and a stale last word."""
import ctypes as c
import struct,sys
from pathlib import Path

lib=c.CDLL(str(Path(sys.argv[1]).resolve()/'libwsp15_swap_price.so'))
fn=lib.swap_price
fn.argtypes=[c.c_void_p,c.c_uint64]*3+[c.c_int64]
fn.restype=c.c_uint64

def check(old,update,expected,budget=1,truncated=False):
    original=b'x'*472+old
    output=c.create_string_buffer(original,len(original))
    z=fn(original,len(original),update,len(update)-int(truncated),output,len(original),budget)
    if bool(z)==expected:raise AssertionError('status')
    if output.raw!=(b'x'*472+update if expected else original):raise AssertionError('materialized')
    return output.raw
zero=bytes(9516)
for code in (95,123,124,133,94,134,255):
    for sign in (0,1):
        next_body=zero[:-4]+struct.pack('<I',(sign<<31)|(code<<23))
        check(zero,next_body,95<=code<=133)
        check(zero,next_body,False,0)
        check(zero,next_body,False,truncated=True)
        if 95<=code<=133:check(next_body,zero,True)
base=b'x'*472+zero
shadow=c.create_string_buffer(base,len(base));shadow[-1]=b'X'
previous=shadow.raw
assert fn(base,len(base),zero,len(zero),shadow,len(base),2379)!=0 and previous==shadow.raw
print("Price HIA swap: 51 boundary, budget, inverse and stale tests passed")
