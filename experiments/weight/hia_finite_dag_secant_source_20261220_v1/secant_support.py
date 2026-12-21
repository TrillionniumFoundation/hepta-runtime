"""Symbolic helpers for the secant checker; no HIA/model execution."""
from limb_primitives import selected,store_word,bit_as_word,checked_call
from secant_layout import *

def finite(b,w):
    return b.cmp('ne',b.binary('bit.and',b.binary('int.shr.checked',w,b.const(52,'u64')),
        b.const(2047,'u64')),b.const(2047,'u64'))
def node_at(b,i):return b.add(b.const(HEADER_BYTES),b.mul(i,b.const(NODE_BYTES)))
def edge_base(b,n):return b.add(b.const(HEADER_BYTES),b.mul(n,b.const(NODE_BYTES)))
def edge_at(b,n,e):return b.add(edge_base(b,n),b.mul(e,b.const(EDGE_BYTES)))
def word(b,g,at,k):return b.load(g,b.add(at,b.const(8*k)))
def out_node(b,i):return b.add(b.const(OUTPUT_HEADER_BYTES),b.mul(i,b.const(OUTPUT_NODE_BYTES)))
def out_edge_base(b,n):return b.add(b.const(OUTPUT_HEADER_BYTES),b.mul(n,b.const(OUTPUT_NODE_BYTES)))
def out_edge(b,n,e):return b.add(out_edge_base(b,n),b.mul(e,b.const(OUTPUT_EDGE_BYTES)))
def work_at(b,n,e):return b.add(out_edge_base(b,n),b.mul(e,b.const(OUTPUT_EDGE_BYTES)))
def slot(b,work,k):return b.add(work,b.const(k*SIGNED_BYTES))
def output_size(b,n,e):return b.add(work_at(b,n,e),b.const(WORKSPACE_BYTES))
def get(b,out,k):return b.load(out,b.const(8*k))
def put(b,out,k,v):store_word(b,out,b.const(8*k),v)
def increment(b,out,k,v=None):
    put(b,out,k,b.add(get(b,out,k),b.const(1,'u64') if v is None else v))
def mark_first(b,out,node,edge):
    old=get(b,out,O_FIRST_NODE)
    first=b.cmp('eq',old,b.const(NO_INDEX,'u64'))
    put(b,out,O_FIRST_NODE,selected(b,first,b.cast(node,'u64'),old))
    oldedge=get(b,out,O_FIRST_EDGE)
    put(b,out,O_FIRST_EDGE,selected(b,first,b.cast(edge,'u64'),oldedge))
def emit_cmp(b):
    c=b.fn('secant_compare_f64_bits',[('left','u64'),('right','u64')],['trap'])
    c['lm']=b.binary('bit.and',c['left'],b.const(0x7fffffffffffffff,'u64'))
    c['rm']=b.binary('bit.and',c['right'],b.const(0x7fffffffffffffff,'u64'))
    c['ls']=b.binary('int.shr.checked',c['left'],b.const(63,'u64'))
    c['rs']=b.binary('int.shr.checked',c['right'],b.const(63,'u64'))
    spec=[(k,v.typ) for k,v in c.items()]
    zeros=b.all(b.cmp('eq',c['lm'],b.const(0,'u64')),b.cmp('eq',c['rm'],b.const(0,'u64')))
    b.branch(zeros,'equal',[],'signs',list(c.values()))
    c=b.block('signs',spec)
    b.branch(b.cmp('eq',c['ls'],c['rs']),'same',list(c.values()),'different',[c['ls']])
    c=b.block('different',[('ls','u64')])
    b.ret(selected(b,b.cmp('eq',c['ls'],b.const(1,'u64')),b.const(1,'u32'),b.const(2,'u32')))
    c=b.block('same',spec)
    magn=selected(b,b.cmp('lt',c['lm'],c['rm']),b.const(1,'u32'),b.const(2,'u32'))
    direction=selected(b,b.cmp('eq',c['ls'],b.const(1,'u64')),
        b.binary('int.sub.wrap',b.const(3,'u32'),magn),magn)
    b.ret(selected(b,b.cmp('eq',c['lm'],c['rm']),b.const(0,'u32'),direction))
    b.block('equal',[]);b.ret(b.const(0,'u32'));b.end()

def emit_decode(b):
    c=b.fn('secant_decode_f64',[('out','mutbuf'),('at','usize'),('word','u64')],['read','write','trap'])
    c=b.guard(finite(b,c['word']),4,c)
    c=checked_call(b,'f64_magnitude34',[c['out'],c['at'],c['word']],c)
    b.ret(b.call('kkt_set_sign',[c['out'],c['at'],
        b.binary('int.shr.checked',c['word'],b.const(63,'u64'))]));b.end()

def mark_first_if(b,out,node,edge,test):
    old=get(b,out,O_FIRST_NODE)
    take=b.all(test,b.cmp('eq',old,b.const(NO_INDEX,'u64')))
    put(b,out,O_FIRST_NODE,selected(b,take,b.cast(node,'u64'),old))
    oldedge=get(b,out,O_FIRST_EDGE)
    put(b,out,O_FIRST_EDGE,selected(b,take,b.cast(edge,'u64'),oldedge))
def nodeword(b,out,i,k):return b.load(out,b.add(out_node(b,i),b.const(8*k)))
def setnode(b,out,i,k,value):store_word(b,out,b.add(out_node(b,i),b.const(8*k)),value)
def edgeword(b,out,n,e,k):return b.load(out,b.add(out_edge(b,n,e),b.const(8*k)))
def setedge(b,out,n,e,k,value):store_word(b,out,b.add(out_edge(b,n,e),b.const(8*k)),value)
