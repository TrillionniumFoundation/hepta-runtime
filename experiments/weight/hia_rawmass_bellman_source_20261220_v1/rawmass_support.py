"""Symbolic helpers. No HIA/native/reference execution."""
from limb_primitives66 import selected, store_word, word_at, checked_call
from rawmass_layout import *

def finite(b, w):
    e=b.binary('bit.and', b.binary('int.shr.checked',w,b.const(52,'u64')),b.const(2047,'u64'))
    return b.cmp('ne',e,b.const(2047,'u64'))
def nonnegative(b,w):
    mag=b.binary('bit.and',w,b.const(0x7fffffffffffffff,'u64'))
    sign=b.binary('int.shr.checked',w,b.const(63,'u64'))
    return b.any(b.cmp('eq',sign,b.const(0,'u64')),b.cmp('eq',mag,b.const(0,'u64')))
def positive(b,w):
    return b.all(nonnegative(b,w),b.cmp('ne',b.binary('bit.and',w,b.const(0x7fffffffffffffff,'u64')),b.const(0,'u64')))
def node_at(b,i):return b.add(b.const(HEADER_BYTES),b.mul(i,b.const(NODE_BYTES)))
def edge_base(b,n):return b.add(b.const(HEADER_BYTES),b.mul(n,b.const(NODE_BYTES)))
def edge_at(b,n,e):return b.add(edge_base(b,n),b.mul(e,b.const(EDGE_BYTES)))
def word(b,g,at,k):return b.load(g,b.add(at,b.const(8*k)))
def out_node(b,i):return b.add(b.const(OUTPUT_HEADER_BYTES),b.mul(i,b.const(OUTPUT_NODE_BYTES)))
def work_at(b,n):return b.add(b.const(OUTPUT_HEADER_BYTES),b.mul(n,b.const(OUTPUT_NODE_BYTES)))
def slot(b,work,k):return b.add(work,b.const(k*SIGNED_BYTES))
def output_size(b,n):return b.add(work_at(b,n),b.const(WORKSPACE_BYTES))
def get(b,out,k):return b.load(out,b.const(8*k))
def put(b,out,k,v):store_word(b,out,b.const(8*k),v)
def increment(b,out,k,v=None):
    put(b,out,k,b.add(get(b,out,k),b.const(1,'u64') if v is None else v))
def terminal(b,a):return b.any(b.cmp('eq',a,b.const(0,'u64')),b.cmp('eq',a,b.const(4,'u64')),b.cmp('eq',a,b.const(5,'u64')))
