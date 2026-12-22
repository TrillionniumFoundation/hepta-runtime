# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import importlib.util
from contract import MAGIC,OUT_MAGIC,TARGET,MAX_EVENTS


def source_text():
    p=Path(__file__).resolve().parents[1]/'hia_support_edit_reachability_20261221_0b80/source/hia_builder.py'
    spec=importlib.util.spec_from_file_location('recursive_q32_builder',p)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    b=module.Builder();b.lines[0]='hia-asm.v1 hepta.hia.program.v9 wsp_recursive_value_q32_v1'
    k=lambda x:b.const(x,'u64')
    select=lambda p,x,y:b.op('select',[p,x,y],x.typ)
    xor=lambda x,y:b.binary('bit.xor',x,y)
    neg=lambda x:b.binary('int.sub.wrap',k(0),x)
    sign=lambda x:b.binary('int.shr.checked',x,k(63))
    scmp=lambda op,x,y:b.cmp(op,xor(x,k(1<<63)),xor(y,k(1<<63)))
    c=b.fn(TARGET,[('g','readbuf'),('out','mutbuf')],['read','write','trap'])
    c['length']=b.op('buffer.len',[c['g']],'usize');c['outlen']=b.op('buffer.len',[c['out']],'usize')
    c=b.guard(b.cmp('ge',c['length'],b.const(64)),1,c)
    for key,at in [('magic',0),('version',8),('count',16),('lo',24),('hi',32),('terminal',40),('r0',48),('r1',56)]:c[key]=b.load(c['g'],b.const(at))
    c=b.guard(b.all(*[b.cmp('eq',c[key],k(value)) for key,value in [('magic',MAGIC),('version',1),('r0',0),('r1',0)]]),2,c)
    c=b.guard(b.all(b.cmp('ge',c['count'],k(1)),b.cmp('le',c['count'],k(MAX_EVENTS))),3,c)
    c['n']=b.cast(c['count'],'usize')
    c=b.guard(b.all(b.cmp('eq',c['length'],b.add(b.const(64),b.mul(c['n'],b.const(24)))),b.cmp('eq',c['outlen'],b.add(b.const(72),b.mul(c['n'],b.const(8))))),1,c)
    c=b.guard(b.all(scmp('lt',c['lo'],c['hi']),scmp('ge',c['terminal'],c['lo']),scmp('le',c['terminal'],c['hi'])),4,c)
    base=[('g','readbuf'),('out','mutbuf'),('n','usize'),('lo','u64'),('hi','u64'),('terminal','u64')]
    check=base+[('i','usize')]
    b.jump('validate',[c[x] for x,_ in base]+[b.const(0)])
    c=b.block('validate',check)
    b.branch(b.cmp('lt',c['i'],c['n']),'event',list(c.values()),'initialize',[c[x] for x,_ in base])
    c=b.block('event',check);at=b.add(b.const(64),b.mul(c['i'],b.const(24)))
    for key,offset in [('sequence',0),('instant',8),('discount',16)]:c[key]=b.load(c['g'],at,offset)
    c=b.guard(b.cmp('eq',c['sequence'],b.add(b.cast(c['i'],'u64'),k(1))),6,c)
    c=b.guard(b.all(scmp('ge',c['instant'],c['lo']),scmp('le',c['instant'],c['hi'])),4,c)
    c=b.guard(b.cmp('le',c['discount'],k(1<<32)),5,c)
    b.jump('validate',[c[x] for x,_ in base]+[b.add(c['i'],b.const(1))])
    c=b.block('initialize',base)
    b.op('buffer.store.u64.le',[c['out'],b.add(b.const(64),b.mul(c['n'],b.const(8))),c['terminal']])
    loop=base+[('i','usize'),('next','u64'),('projections','u64')]
    b.jump('backward',[c[x] for x,_ in base]+[c['n'],c['terminal'],k(0)])
    c=b.block('backward',loop)
    b.branch(b.cmp('gt',c['i'],b.const(0)),'step',list(c.values()),'finish',[c[x] for x,_ in base]+[c['projections']])
    c=b.block('step',loop);index=b.binary('int.sub.checked',c['i'],b.const(1));at=b.add(b.const(64),b.mul(index,b.const(24)))
    instant=b.load(c['g'],at,8);discount=b.load(c['g'],at,16)
    negative=b.cmp('eq',sign(c['next']),k(1));magnitude=select(negative,neg(c['next']),c['next'])
    high=b.binary('int.shr.checked',magnitude,k(32));low=b.binary('bit.and',magnitude,k((1<<32)-1))
    low_product=b.mul(low,discount)
    floor=b.add(b.mul(high,discount),b.binary('int.shr.checked',low_product,k(32)))
    remainder=b.binary('bit.and',low_product,k((1<<32)-1))
    odd=b.cmp('ne',b.binary('bit.and',floor,k(1)),k(0))
    increment=b.any(b.cmp('gt',remainder,k(1<<31)),b.all(b.cmp('eq',remainder,k(1<<31)),odd))
    rounded=b.add(floor,select(increment,k(1),k(0)));continuation=select(negative,neg(rounded),rounded)
    total=b.binary('int.add.wrap',instant,continuation)
    same_sign=b.cmp('eq',sign(instant),sign(continuation));changed_sign=b.cmp('ne',sign(instant),sign(total))
    overflow=b.all(same_sign,changed_sign)
    ordinary=select(scmp('lt',total,c['lo']),c['lo'],select(scmp('gt',total,c['hi']),c['hi'],total))
    extreme=select(b.cmp('eq',sign(instant),k(1)),c['lo'],c['hi'])
    result=select(overflow,extreme,ordinary)
    projected=b.any(overflow,b.cmp('ne',ordinary,total))
    count=b.add(c['projections'],select(projected,k(1),k(0)))
    b.op('buffer.store.u64.le',[c['out'],b.add(b.const(64),b.mul(index,b.const(8))),result])
    b.jump('backward',[c[x] for x,_ in base]+[index,result,count])
    c=b.block('finish',base+[('projections','u64')])
    words=[k(OUT_MAGIC),k(1),b.cast(c['n'],'u64'),c['projections'],k(0),k(0),k(0),k(0)]
    for i,word in enumerate(words):b.op('buffer.store.u64.le',[c['out'],b.const(8*i),word])
    b.ret(b.const(0,'u32'));b.end()
    return '\n'.join(b.lines)+'\n'


if __name__=='__main__':Path(__file__).with_name('recursive_value.hepta').write_text(source_text())
