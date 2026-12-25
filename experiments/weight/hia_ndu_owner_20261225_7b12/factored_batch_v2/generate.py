# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate genuine integer-HIA control, bank decoding and interval arithmetic."""
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'risk53_native_v1'))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'maxaffine_native_v1'))
from hia_builder import Builder
import generate_dot_hia as qualified
from contract import *

class G(Builder):
    def __init__(self):
        super().__init__();self.serial=100000;self.seq=0;self.bounds={};self.func=''
        old=qualified.source_text();cut=old.index('fn '+qualified.TARGET+'(')
        self.lines=old[:cut].rstrip().splitlines()
        self.lines[0]='hia-asm.v1 hepta.hia.program.v9 factored33_batch7_v2'
    def fn(self,name,spec,effects,returns='u32'):
        self.func=name;return super().fn(name,spec,effects,returns)
    def label(self,p):self.seq+=1;return p+'_'+str(self.seq)
    def cu(self,x):return self.const(x,'u64')
    def ci(self,x):return self.const(x,'i64')
    def sub(self,a,b):return self.binary('int.sub.checked',a,b)
    def choose(self,t,a,b):return self.op('select',[t,a,b],a.typ)
    def ld(self,buf,at,field=0,signed=False):
        at=self.const(at) if type(at) is int else at
        v=self.load(buf,at,field)
        return self.cast(v,'i64') if signed else v
    def st(self,buf,at,v,field=0):
        at=self.const(at) if type(at) is int else at
        if field:at=self.add(at,self.const(field))
        if type(v) is int:v=self.cu(v)
        self.op('buffer.store.u64.le',[buf,at,self.cast(v,'u64')])
    def call(self,name,args,typ='u32'):return self.op('call',args,typ,{'function':name})
    def na(self,node):return self.add(self.const(NODE_BASE),self.mul(self.cast(node,'usize'),self.const(128)))
    def ga(self,group):return self.add(self.const(GROUP_BASE),self.mul(self.cast(group,'usize'),self.const(32)))
    def fa(self,depth):return self.add(self.const(STATE_HEADER),self.mul(self.cast(depth,'usize'),self.const(FRAME_BYTES)))
    def goff(self,p,g):return self.mul(self.cast(self.ld(p,self.ga(g),8),'usize'),self.const(16))
    def has(self,mask,action):
        action=self.cu(action) if type(action) is int else action
        return self.cmp('ne',self.binary('bit.and',mask,self.binary('int.shl.checked',self.cu(1),action)),self.cu(0))
    def zero(self,c,buf,start,end,code,bound):
        start=self.const(start) if type(start) is int else start
        end=self.const(end) if type(end) is int else end
        c['zero_start']=start;c['zero_end']=end
        def body(z):
            at=self.add(z['zero_start'],self.mul(z['zero_i'],self.const(8)))
            return self.guard(self.cmp('eq',self.ld(z[buf],at),self.cu(0)),code,z)
        c=self.loop(c,'zero_i',self.binary('int.div.checked',self.sub(end,start),self.const(8)),body,bound)
        del c['zero_start'];del c['zero_end'];return c
    def loop(self,c,key,limit,body,bound):
        if type(limit) is int:limit=self.const(limit)
        base=[(k,v.typ) for k,v in c.items()]; limkey=key+'_limit'
        spec=base+[(key,'usize'),(limkey,'usize')]
        loop,run,end=self.label('loop'),self.label('body'),self.label('after')
        self.bounds[self.func+':'+loop]=bound
        self.jump(loop,list(c.values())+[self.const(0),limit])
        z=self.block(loop,spec)
        self.branch(self.cmp('lt',z[key],z[limkey]),run,list(z.values()),end,[z[k] for k,_ in base])
        z=self.block(run,spec);z=body(z)
        self.jump(loop,[z[k] for k,_ in base]+[self.add(z[key],self.const(1)),z[limkey]])
        return self.block(end,base)
    def kindcheck(self,c,g,kind,code=25):
        c['gid']=g
        c=self.guard(self.cmp('lt',c['gid'],self.ld(c['p'],24)),code,c)
        c=self.guard(self.cmp('eq',self.ld(c['p'],self.ga(c['gid'])),self.cu(kind)),code,c)
        bit=self.binary('int.shl.checked',self.cu(1),self.binary('int.rem.checked',c['gid'],self.cu(64)))
        small=self.cmp('lt',c['gid'],self.cu(64))
        c['used0']=self.binary('bit.or',c['used0'],self.choose(small,bit,self.cu(0)))
        c['used1']=self.binary('bit.or',c['used1'],self.choose(small,self.cu(0),bit))
        del c['gid'];return c

def emit_plan(g):
    b=g;c=b.fn('fb2_validate_plan',[('p','readbuf')],['read','trap'])
    c=b.guard(b.cmp('eq',b.op('buffer.len',[c['p']],'usize'),b.const(PLAN_BYTES)),20,c)
    checks=[b.cmp('eq',b.ld(c['p'],j*8),b.cu(v)) for j,v in ((0,MAGIC_PLAN),(1,2),(5,3))]
    c=b.guard(b.all(*checks),21,c)
    c['n']=b.cast(b.ld(c['p'],16),'usize');c['g']=b.cast(b.ld(c['p'],24),'usize');c['sc']=b.cast(b.ld(c['p'],32),'usize')
    c=b.guard(b.all(b.cmp('ge',c['n'],b.const(3)),b.cmp('le',c['n'],b.const(MAX_NODES)),b.cmp('ge',c['g'],b.const(8)),b.cmp('le',c['g'],b.const(MAX_GROUPS)),b.cmp('ge',c['sc'],b.const(1)),b.cmp('le',c['sc'],b.const(MAX_SCALARS))),22,c)
    checks=[b.cmp('eq',b.ld(c['p'],384+8*j),b.cu(v)) for j,v in enumerate(struct.unpack('<4Q',bytes.fromhex(PROFILE_SHA)))]
    checks+=[b.any(*(b.cmp('ne',b.ld(c['p'],at+8*j),b.cu(0)) for j in range(4))) for at in range(128,480,32)]
    for at in (480,488):checks+=[b.cmp('gt',b.ld(c['p'],at),b.cu(0)),b.cmp('lt',b.ld(c['p'],at),b.cu(1<<63))]
    checks+=[b.cmp('eq',b.ld(c['p'],at),b.cu(0)) for at in (496,504)]
    c=b.guard(b.all(*checks),23,c);c['offset']=b.cu(0)
    def groups(z):
        at=b.ga(z['j']);kind=b.ld(z['p'],at);size=b.ld(z['p'],at,16)
        good=b.any(*(b.all(b.cmp('eq',kind,b.cu(k)),b.cmp('eq',size,b.cu(s))) for k,s in enumerate((1089,1,99,33))))
        z=b.guard(b.all(good,b.cmp('eq',b.ld(z['p'],at,8),z['offset']),b.cmp('eq',b.ld(z['p'],at,24),b.cu(0))),24,z)
        z['offset']=b.add(z['offset'],b.ld(z['p'],b.ga(z['j']),16));return z
    c=b.loop(c,'j',c['g'],groups,MAX_GROUPS)
    c=b.guard(b.cmp('eq',c['offset'],b.cast(c['sc'],'u64')),24,c)
    c=b.zero(c,'p',b.ga(c['g']),PLAN_BYTES,24,MAX_GROUPS*4)
    del c['offset'];c['used0']=b.cu(0);c['used1']=b.cu(0)
    def transitions(z):return b.kindcheck(z,b.ld(z['p'],b.add(b.const(48),b.mul(z['t'],b.const(8)))),0)
    c=b.loop(c,'t',6,transitions,6);c=b.kindcheck(c,b.ld(c['p'],96),1)
    roots=[b.ld(c['p'],104+8*j) for j in range(3)]
    c=b.guard(b.all(*(b.cmp('ne',roots[a],roots[d]) for a,d in ((0,1),(0,2),(1,2)))),25,c)
    def rootcheck(z):
        z['root']=b.ld(z['p'],b.add(b.const(104),b.mul(z['r'],b.const(8))))
        z=b.guard(b.cmp('lt',z['root'],b.cast(z['n'],'u64')),25,z)
        z=b.guard(b.cmp('eq',b.ld(z['p'],b.na(z['root'])),b.cast(z['r'],'u64')),25,z)
        del z['root'];return z
    c=b.loop(c,'r',3,rootcheck,3)
    def nodes(z):
        z['at']=b.na(z['node']);z['tick']=b.ld(z['p'],z['at']);z['mask']=b.ld(z['p'],z['at'],8)
        shape=b.any(b.all(b.cmp('eq',z['tick'],b.cu(6)),b.cmp('eq',z['mask'],b.cu(49))),b.all(b.cmp('lt',z['tick'],b.cu(6)),b.any(*(b.cmp('eq',z['mask'],b.cu(v)) for v in (51,55,59)))))
        z=b.guard(b.all(shape,b.cmp('eq',b.ld(z['p'],z['at'],48),b.cu(0)),b.cmp('eq',b.ld(z['p'],z['at'],56),b.cu(0))),26,z)
        z=b.kindcheck(z,b.ld(z['p'],z['at'],16),2);z['edges']=b.cu(0)
        for a in (1,2,3):
            cnt=b.ld(z['p'],z['at'],16+8*a)
            valid=b.choose(b.has(z['mask'],a),b.all(b.cmp('ge',cnt,b.cu(1)),b.cmp('le',cnt,b.cu(3))),b.cmp('eq',cnt,b.cu(0)))
            z=b.guard(valid,26,z);z['edges']=b.add(z['edges'],b.ld(z['p'],z['at'],16+8*a))
        z=b.guard(b.cmp('le',z['edges'],b.cu(4)),26,z)
        def edgecheck(v):
            v['ea']=b.add(v['at'],b.add(b.const(64),b.mul(v['e'],b.const(16))))
            v['child']=b.ld(v['p'],v['ea'])
            v=b.guard(b.all(b.cmp('gt',v['child'],b.cast(v['node'],'u64')),b.cmp('lt',v['child'],b.cast(v['n'],'u64'))),27,v)
            v=b.guard(b.cmp('eq',b.ld(v['p'],b.na(v['child'])),b.add(v['tick'],b.cu(1))),27,v)
            v=b.kindcheck(v,b.ld(v['p'],v['ea'],8),3);del v['ea'];del v['child'];return v
        z=b.loop(z,'e',b.cast(z['edges'],'usize'),edgecheck,4)
        z=b.zero(z,'p',b.add(z['at'],b.add(b.const(64),b.mul(b.cast(z['edges'],'usize'),b.const(16)))),b.add(z['at'],b.const(128)),27,8)
        for k in ('at','tick','mask','edges'):del z[k]
        return z
    c=b.loop(c,'node',c['n'],nodes,MAX_NODES)
    c=b.zero(c,'p',b.na(c['n']),GROUP_BASE,27,MAX_NODES*16)
    # Compare used bits one at a time, avoiding a forbidden shift by 64.
    def used(z):
        word=b.choose(b.cmp('lt',z['gg'],b.const(64)),z['used0'],z['used1'])
        bit=b.binary('int.shl.checked',b.cu(1),b.cast(b.binary('int.rem.checked',z['gg'],b.const(64)),'u64'))
        return b.guard(b.cmp('ne',b.binary('bit.and',word,bit),b.cu(0)),25,z)
    c=b.loop(c,'gg',c['g'],used,MAX_GROUPS);b.ret(b.const(0,'u32'));b.end()

def emit_bank(b):
    ws=[('w'+str(j),'readbuf') for j in range(4)]
    c=b.fn('fb2_bank_word',ws+[('at','usize')],['read','trap'],'u64')
    for j in range(3):
        yes,no=b.label('bank_chunk'),b.label('bank_next');sp=[(k,v.typ) for k,v in c.items()]
        b.branch(b.cmp('lt',c['at'],b.const((j+1)*65536)),yes,list(c.values()),no,list(c.values()))
        z=b.block(yes,sp);b.ret(b.ld(z['w'+str(j)],b.sub(z['at'],b.const(j*65536))))
        c=b.block(no,sp)
    b.ret(b.ld(c['w3'],b.sub(c['at'],b.const(3*65536))));b.end()
    c=b.fn('fb2_decode_bank',[('p','readbuf'),*ws,('d','mutbuf')],['read','write','trap'])
    c['count']=b.cast(b.ld(c['p'],32),'usize');c['group']=b.const(0)
    def scalar(z):
        ga=b.ga(z['group']);end=b.add(b.ld(z['p'],ga,8),b.ld(z['p'],ga,16))
        z['group']=b.add(z['group'],b.choose(b.cmp('eq',b.cast(z['k'],'u64'),end),b.const(1),b.const(0)))
        z['kind']=b.ld(z['p'],b.ga(z['group']))
        for suffix,extra in (('lo',0),('hi',8)):
            at=b.add(b.mul(z['k'],b.const(16)),b.const(extra))
            z[suffix]=b.call(qualified.DECODE,[b.call('fb2_bank_word',[z['w'+str(j)] for j in range(4)]+[at],'u64')],'i64')
        z=b.guard(b.all(b.cmp('ne',z['lo'],b.ci(qualified.BAD)),b.cmp('ne',z['hi'],b.ci(qualified.BAD))),31,z)
        lower=b.choose(b.cmp('eq',z['kind'],b.cu(2)),b.ci(-24*Q),b.ci(0))
        z=b.guard(b.all(b.cmp('ge',z['lo'],lower),b.cmp('le',z['lo'],z['hi']),b.cmp('le',z['hi'],b.ci(Q)),b.cmp('le',z['hi'],b.add(z['lo'],b.ci(1)))),32,z)
        at=b.mul(z['k'],b.const(16));b.st(z['d'],at,z['lo']);b.st(z['d'],at,z['hi'],8)
        for k in ('kind','lo','hi'):del z[k]
        return z
    c=b.loop(c,'k',c['count'],scalar,MAX_SCALARS);del c['group']
    def transition(z):
        z['offset']=b.goff(z['p'],b.ld(z['p'],b.add(b.const(48),b.mul(z['t'],b.const(8)))))
        def row(v):
            v['sl']=b.ci(0);v['sh']=b.ci(0)
            def element(w):
                at=b.add(w['offset'],b.mul(b.add(b.mul(w['row'],b.const(33)),w['col']),b.const(16)))
                w['sl']=b.add(w['sl'],b.ld(w['d'],at,signed=True));w['sh']=b.add(w['sh'],b.ld(w['d'],at,8,signed=True));return w
            v=b.loop(v,'col',33,element,33);v=b.guard(b.all(b.cmp('le',v['sl'],b.ci(Q)),b.cmp('ge',v['sh'],b.ci(Q))),33,v)
            del v['sl'];del v['sh'];return v
        z=b.loop(z,'row',33,row,33);del z['offset'];return z
    c=b.loop(c,'t',6,transition,6)
    def node(z):
        z['at']=b.na(z['node']);z['c1']=b.ld(z['p'],z['at'],24)
        z['c12']=b.add(z['c1'],b.ld(z['p'],z['at'],32))
        z['total']=b.add(z['c12'],b.ld(z['p'],z['at'],40))
        def hidden(t):
            t['sl']=b.ci(0);t['sh']=b.ci(0)
            def edge(r):
                ea=b.add(r['at'],b.add(b.const(72),b.mul(r['e'],b.const(16))))
                at=b.add(b.goff(r['p'],b.ld(r['p'],ea)),b.mul(r['h'],b.const(16)))
                r['sl']=b.add(r['sl'],b.ld(r['d'],at,signed=True));r['sh']=b.add(r['sh'],b.ld(r['d'],at,8,signed=True))
                k=b.add(b.cast(r['e'],'u64'),b.cu(1))
                r['boundary']=b.any(b.cmp('eq',k,r['c1']),b.cmp('eq',k,r['c12']),b.cmp('eq',k,r['total']))
                valid=b.all(b.cmp('le',r['sl'],b.ci(Q)),b.cmp('ge',r['sh'],b.ci(Q)))
                r=b.guard(b.any(b.op('bool.not',[r['boundary']],'bool'),valid),34,r)
                r['sl']=b.choose(r['boundary'],b.ci(0),r['sl']);r['sh']=b.choose(r['boundary'],b.ci(0),r['sh']);del r['boundary'];return r
            t=b.loop(t,'e',b.cast(t['total'],'usize'),edge,4);del t['sl'];del t['sh'];return t
        z=b.loop(z,'h',33,hidden,33)
        for k in ('at','c1','c12','total'):del z[k]
        return z
    c=b.loop(c,'node',b.cast(b.ld(c['p'],16),'usize'),node,MAX_NODES)
    b.ret(b.const(0,'u32'));b.end()

def emit_numeric(b):
    common=[('d','readbuf'),('s','mutbuf'),('wstart','usize'),('stride','usize'),('qstart','usize'),('upper','bool')]
    c=b.fn('fb2_dot_endpoint',common,['read','trap'],'i64');c['sum']=b.ci(0)
    def term(z):
        wa=b.add(z['wstart'],b.mul(z['j'],z['stride']));qa=b.add(z['qstart'],b.mul(z['j'],b.const(16)))
        w=b.ld(z['d'],b.add(wa,b.choose(z['upper'],b.const(8),b.const(0))),signed=True)
        qlo=b.ld(z['s'],qa);qhi=b.ld(z['s'],qa,8)
        mass=b.choose(b.cmp('lt',w,b.ci(0)),b.choose(z['upper'],qlo,qhi),b.choose(z['upper'],qhi,qlo))
        value=b.call(qualified.MULTIPLY,[w,mass,z['upper']],'i64');z['sum']=b.add(z['sum'],value);return z
    c=b.loop(c,'j',33,term,33);b.ret(c['sum']);b.end()
    c=b.fn('fb2_cost_endpoint',[('d','readbuf'),('s','mutbuf'),('start','usize'),('qstart','usize'),('upper','bool')],['read','trap'],'i64')
    c['coef']=b.sub(b.ci(0),b.ld(c['d'],b.add(c['start'],b.choose(c['upper'],b.const(0),b.const(8))),signed=True));c['sum']=b.ci(0)
    def cost(z):
        qa=b.add(z['qstart'],b.mul(z['j'],b.const(16)));mass=b.ld(z['s'],b.add(qa,b.choose(z['upper'],b.const(0),b.const(8))))
        z['sum']=b.add(z['sum'],b.call(qualified.MULTIPLY,[z['coef'],mass,z['upper']],'i64'));return z
    c=b.loop(c,'j',33,cost,33);b.ret(c['sum']);b.end()

def emit_finish(b):
    spec=[('p','readbuf'),('s','mutbuf'),('depth','usize')]
    c=b.fn('fb2_finish',spec,['read','write','trap']);c['at']=b.fa(c['depth']);c['mask']=b.ld(c['p'],b.na(b.ld(c['s'],c['at'],8)),8)
    c['lo']=b.ci(-32*Q);c['hi']=b.ci(-32*Q);c['winner']=b.cu(0)
    def action(z):
        a=b.add(z['at'],b.add(b.const(1120),b.mul(z['act'],b.const(16))))
        lo=b.ld(z['s'],a,signed=True);hi=b.ld(z['s'],a,8,signed=True);enabled_=b.has(z['mask'],b.cast(z['act'],'u64'))
        better=b.all(enabled_,b.cmp('gt',lo,z['lo']));higher=b.all(enabled_,b.cmp('gt',hi,z['hi']))
        z['lo']=b.choose(better,lo,z['lo']);z['hi']=b.choose(higher,hi,z['hi']);z['winner']=b.choose(better,b.cast(z['act'],'u64'),z['winner']);return z
    c=b.loop(c,'act',6,action,6)
    root,child=b.label('root_finish'),b.label('child_finish');spec=[(k,v.typ) for k,v in c.items()]
    b.branch(b.cmp('eq',c['depth'],b.const(0)),root,list(c.values()),child,list(c.values()))
    z=b.block(child,spec);z['pa']=b.fa(b.sub(z['depth'],b.const(1)))
    z['pl']=b.add(b.ld(z['s'],z['pa'],48,signed=True),z['lo']);z['ph']=b.add(b.ld(z['s'],z['pa'],56,signed=True),z['hi'])
    z=b.guard(b.all(b.cmp('ge',z['pl'],b.ci(-32*Q)),b.cmp('le',z['pl'],z['ph']),b.cmp('le',z['ph'],b.ci(2*Q))),50,z)
    b.st(z['s'],z['pa'],z['pl'],48);b.st(z['s'],z['pa'],z['ph'],56)
    b.st(z['s'],z['pa'],b.add(b.ld(z['s'],z['pa'],24),b.cu(1)),24)
    b.op('buffer.fill_range',[z['s'],z['at'],b.const(FRAME_BYTES),b.const(0,'u8')]);b.st(z['s'],40,z['depth']);b.ret(b.const(0,'u32'))
    z=b.block(root,spec);z['cert']=b.const(True,'bool')
    def certify(v):
        a=b.cast(v['a'],'u64');other=b.ld(v['s'],b.add(v['at'],b.add(b.const(1128),b.mul(v['a'],b.const(16)))),signed=True)
        margin=b.choose(b.cmp('lt',a,v['winner']),b.cmp('gt',v['lo'],other),b.cmp('ge',v['lo'],other))
        required=b.all(b.has(v['mask'],a),b.cmp('ne',a,v['winner']))
        v['cert']=b.all(v['cert'],b.any(b.op('bool.not',[required],'bool'),margin));return v
    z=b.loop(z,'a',6,certify,6)
    b.st(z['s'],z['at'],2);b.st(z['s'],24,2);b.st(z['s'],80,b.choose(z['cert'],z['winner'],b.cu(255)))
    b.st(z['s'],88,b.choose(z['cert'],b.cu(1),b.cu(0)));b.st(z['s'],96,z['lo']);b.st(z['s'],104,z['hi']);b.ret(b.const(0,'u32'));b.end()

def emit_push(b):
    c=b.fn('fb2_push',[('p','readbuf'),('d','readbuf'),('s','mutbuf'),('depth','usize')],['read','write','trap'])
    c['at']=b.fa(c['depth']);c['na']=b.na(b.ld(c['s'],c['at'],8));act=b.ld(c['s'],c['at'],16);edge=b.ld(c['s'],c['at'],24)
    base=b.add(b.choose(b.cmp('gt',act,b.cu(1)),b.ld(c['p'],c['na'],24),b.cu(0)),b.choose(b.cmp('gt',act,b.cu(2)),b.ld(c['p'],c['na'],32),b.cu(0)))
    ea=b.add(c['na'],b.add(b.const(64),b.mul(b.cast(b.add(base,edge),'usize'),b.const(16))))
    c['child']=b.ld(c['p'],ea);c['emission']=b.goff(c['p'],b.ld(c['p'],ea,8));c['ca']=b.fa(b.add(c['depth'],b.const(1)))
    b.st(c['s'],c['ca'],c['child'],8)
    def hidden(z):
        wa=b.add(z['emission'],b.mul(z['j'],b.const(16)));qa=b.add(z['at'],b.add(b.const(592),b.mul(z['j'],b.const(16))))
        da=b.add(z['ca'],b.add(b.const(64),b.mul(z['j'],b.const(16))))
        for end in (0,1):
            coef=b.ld(z['d'],wa,8*end,signed=True);mass=b.ld(z['s'],qa,8*end)
            value=b.call(qualified.MULTIPLY,[coef,mass,b.const(bool(end),'bool')],'i64');b.st(z['s'],da,value,8*end)
        return z
    c=b.loop(c,'j',33,hidden,33);b.st(c['s'],40,b.add(c['depth'],b.const(2)));b.ret(b.const(0,'u32'));b.end()

def emit_begin(b):
    c=b.fn('fb2_begin_action',[('p','readbuf'),('d','readbuf'),('s','mutbuf'),('depth','usize'),('action','u64')],['read','write','trap'])
    at=b.fa(c['depth']);start=b.goff(c['p'],b.ld(c['p'],96));qstart=b.add(at,b.const(64))
    b.st(c['s'],at,c['action'],16);b.st(c['s'],at,0,24)
    for end in (0,1):b.st(c['s'],at,b.call('fb2_cost_endpoint',[c['d'],c['s'],start,qstart,b.const(bool(end),'bool')],'i64'),48+8*end)
    b.ret(b.const(0,'u32'));b.end()

def emit_step(b):
    common=[('p','readbuf'),('d','readbuf'),('s','mutbuf')]
    c=b.fn('fb2_step',common,['read','write','trap'])
    c=b.guard(b.cmp('lt',b.ld(c['s'],48),b.cu(8191)),52,c)
    init,active,finish=b.label('initialize'),b.label('active'),b.label('step_result')
    b.branch(b.cmp('eq',b.ld(c['s'],16),b.cu(1)),init,list(c.values()),active,list(c.values()))
    z=b.block(init,common);b.st(z['s'],16,2);b.st(z['s'],24,1);b.st(z['s'],40,1);b.st(z['s'],48,1);b.ret(b.const(0,'u32'))
    c=b.block(active,common);c['depth']=b.sub(b.cast(b.ld(c['s'],40),'usize'),b.const(1));c['at']=b.fa(c['depth'])
    c['na']=b.na(b.ld(c['s'],c['at'],8));c['tick']=b.ld(c['p'],c['na']);c['mask']=b.ld(c['p'],c['na'],8)
    enter,resume=b.label('enter'),b.label('resume');spec=[(k,v.typ) for k,v in c.items()]
    b.branch(b.cmp('eq',b.ld(c['s'],c['at']),b.cu(0)),enter,list(c.values()),resume,list(c.values()))
    z=b.block(enter,spec);z['term']=b.goff(z['p'],b.ld(z['p'],z['na'],16))
    for k,a in enumerate((0,4,5)):
        start=b.add(z['term'],b.const(k*33*16));qs=b.add(z['at'],b.const(64))
        for end in (0,1):
            value=b.call('fb2_dot_endpoint',[z['d'],z['s'],start,b.const(16),qs,b.const(bool(end),'bool')],'i64')
            b.st(z['s'],z['at'],value,1120+a*16+end*8)
    leaf,cont=b.label('terminal'),b.label('predict');ss=[(k,v.typ) for k,v in z.items()]
    b.branch(b.cmp('eq',z['tick'],b.cu(6)),leaf,list(z.values()),cont,list(z.values()))
    v=b.block(leaf,ss);rc=b.call('fb2_finish',[v['p'],v['s'],v['depth']]);b.jump(finish,[v['s'],rc])
    v=b.block(cont,ss);v['tr']=b.goff(v['p'],b.ld(v['p'],b.add(b.const(48),b.mul(b.cast(v['tick'],'usize'),b.const(8)))))
    def predict(w):
        start=b.add(w['tr'],b.mul(w['col'],b.const(16)));qs=b.add(w['at'],b.const(64));dst=b.add(w['at'],b.add(b.const(592),b.mul(w['col'],b.const(16))))
        for end in (0,1):
            value=b.call('fb2_dot_endpoint',[w['d'],w['s'],start,b.const(33*16),qs,b.const(bool(end),'bool')],'i64');b.st(w['s'],dst,value,8*end)
        return w
    v=b.loop(v,'col',33,predict,33);b.st(v['s'],v['at'],1)
    b.call('fb2_begin_action',[v['p'],v['d'],v['s'],v['depth'],b.cu(1)])
    rc=b.call('fb2_push',[v['p'],v['d'],v['s'],v['depth']]);b.jump(finish,[v['s'],rc])
    z=b.block(resume,spec);z['action']=b.ld(z['s'],z['at'],16);z['edge']=b.ld(z['s'],z['at'],24)
    cnt=b.ld(z['p'],b.add(z['na'],b.add(b.const(16),b.mul(b.cast(z['action'],'usize'),b.const(8)))))
    push,completed=b.label('next_edge'),b.label('action_finished');ss=[(k,v.typ) for k,v in z.items()]
    b.branch(b.cmp('lt',z['edge'],cnt),push,list(z.values()),completed,list(z.values()))
    v=b.block(push,ss);rc=b.call('fb2_push',[v['p'],v['d'],v['s'],v['depth']]);b.jump(finish,[v['s'],rc])
    v=b.block(completed,ss);da=b.add(v['at'],b.add(b.const(1120),b.mul(b.cast(v['action'],'usize'),b.const(16))))
    for end in (0,1):b.st(v['s'],da,b.ld(v['s'],v['at'],48+8*end),8*end)
    next2=b.all(b.cmp('lt',v['action'],b.cu(2)),b.has(v['mask'],2));next3=b.all(b.cmp('lt',v['action'],b.cu(3)),b.has(v['mask'],3))
    v['next']=b.choose(next2,b.cu(2),b.choose(next3,b.cu(3),b.cu(0)))
    again,done=b.label('next_action'),b.label('all_actions_finished');ss=[(k,x.typ) for k,x in v.items()]
    b.branch(b.cmp('ne',v['next'],b.cu(0)),again,list(v.values()),done,list(v.values()))
    w=b.block(again,ss);b.call('fb2_begin_action',[w['p'],w['d'],w['s'],w['depth'],w['next']]);rc=b.call('fb2_push',[w['p'],w['d'],w['s'],w['depth']]);b.jump(finish,[w['s'],rc])
    w=b.block(done,ss);rc=b.call('fb2_finish',[w['p'],w['s'],w['depth']]);b.jump(finish,[w['s'],rc])
    z=b.block(finish,[('s','mutbuf'),('rc','u32')]);ok,err=b.label('step_ok'),b.label('step_failed')
    b.branch(b.cmp('eq',z['rc'],b.const(0,'u32')),ok,[z['s']],err,[z['rc']])
    z=b.block(err,[('rc','u32')]);b.ret(z['rc'])
    z=b.block(ok,[('s','mutbuf')]);b.st(z['s'],48,b.add(b.ld(z['s'],48),b.cu(1)));b.ret(b.const(0,'u32'));b.end()

def emit_batch(b):
    common=[('p','readbuf'),*[('w'+str(j),'readbuf') for j in range(4)],('input','readbuf'),('output','mutbuf'),('trace','mutbuf')]
    c=b.fn(TARGET,common,['read','write','alloc','trap'])
    def checked_call(z,rc):
        ok,err=b.label('validated'),b.label('rejected');sp=[(k,v.typ) for k,v in z.items()]
        b.branch(b.cmp('eq',rc,b.const(0,'u32')),ok,list(z.values()),err,[rc])
        q=b.block(err,[('rc','u32')]);b.ret(q['rc']);return b.block(ok,sp)
    c=checked_call(c,b.call('fb2_validate_plan',[c['p']]))
    c=checked_call(c,b.call('fb2_validate_state',[c['p'],c['input']]))
    checks=[b.cmp('eq',b.op('buffer.len',[c['output']],'usize'),b.const(STATE_BYTES)),b.cmp('eq',b.op('buffer.len',[c['trace']],'usize'),b.const(TRACE_BYTES))]
    total=b.mul(b.ld(c['p'],32),b.cu(16))
    for j in range(4):
        remain=b.binary('int.sub.wrap',total,b.cu(j*65536))
        extent=b.choose(b.cmp('ge',total,b.cu(j*65536)),b.choose(b.cmp('lt',remain,b.cu(65536)),remain,b.cu(65536)),b.cu(0))
        checks.append(b.cmp('eq',b.cast(b.op('buffer.len',[c['w'+str(j)]],'usize'),'u64'),extent))
    c=b.guard(b.all(*checks),30,c)
    for name,size in (('params',PARAM_BYTES),('state',STATE_BYTES),('history',TRACE_BYTES)):c[name]=b.op('buffer.new',[b.const(size)],'buffer')
    view=b.op('borrow.mut',[c['state']],'mutbuf');b.op('buffer.copy',[view,c['input'],b.const(STATE_BYTES)]);b.op('loan.end',[view])
    view=b.op('borrow.mut',[c['params']],'mutbuf');rc=b.call('fb2_decode_bank',[c['p'],*[c['w'+str(j)] for j in range(4)],view]);b.op('loan.end',[view])
    c['count']=b.const(0);loop,publish,cleanup=b.label('batch_loop'),b.label('publish'),b.label('cleanup');sp=[(k,v.typ) for k,v in c.items()]
    b.branch(b.cmp('eq',rc,b.const(0,'u32')),loop,list(c.values()),cleanup,list(c.values())+[rc])
    b.bounds[b.func+':'+loop]=BATCH
    z=b.block(loop,sp)
    pv=b.op('borrow.read',[z['params']],'readbuf');sv=b.op('borrow.mut',[z['state']],'mutbuf')
    rc=b.call('fb2_step',[z['p'],pv,sv]);b.op('loan.end',[sv]);b.op('loan.end',[pv])
    accepted=b.label('batch_step_accepted')
    b.branch(b.cmp('eq',rc,b.const(0,'u32')),accepted,list(z.values()),cleanup,list(z.values())+[rc])
    z=b.block(accepted,sp);sr=b.op('borrow.read',[z['state']],'readbuf');tm=b.op('borrow.mut',[z['history']],'mutbuf')
    at=b.add(b.const(TRACE_HEADER),b.mul(z['count'],b.const(STATE_BYTES)))
    b.op('buffer.copy_range',[tm,sr,at,b.const(0),b.const(STATE_BYTES)]);done=b.cmp('eq',b.ld(sr,24),b.cu(2));b.op('loan.end',[tm]);b.op('loan.end',[sr])
    z['count']=b.add(z['count'],b.const(1))
    b.branch(b.any(done,b.cmp('eq',z['count'],b.const(BATCH))),publish,list(z.values()),loop,list(z.values()))
    z=b.block(publish,sp);sr=b.op('borrow.read',[z['state']],'readbuf');tm=b.op('borrow.mut',[z['history']],'mutbuf')
    header=[b.cu(MAGIC_TRACE),b.cu(2),b.cast(z['count'],'u64'),b.cu(BATCH),b.ld(z['input'],32),b.ld(z['input'],48),b.ld(sr,48),b.choose(b.cmp('eq',b.ld(sr,24),b.cu(2)),b.cu(1),b.cu(0)),b.ld(z['input'],16),b.cu(STATE_BYTES),b.cu(TRACE_HEADER),b.cu(0)]
    for j,value in enumerate(header):b.st(tm,j*8,value)
    for j,value in enumerate(struct.unpack('<4Q',bytes.fromhex(PROFILE_SHA))):b.st(tm,96+j*8,value)
    b.op('buffer.copy_range',[tm,sr,b.const(128),b.const(128),b.const(128)]);b.op('loan.end',[tm])
    hr=b.op('borrow.read',[z['history']],'readbuf')
    b.op('buffer.copy',[z['output'],sr,b.const(STATE_BYTES)]);b.op('buffer.copy',[z['trace'],hr,b.const(TRACE_BYTES)])
    b.op('loan.end',[hr]);b.op('loan.end',[sr]);b.jump(cleanup,list(z.values())+[b.const(0,'u32')])
    z=b.block(cleanup,sp+[('rc','u32')])
    for name in ('history','state','params'):b.op('owner.drop',[z[name]])
    result=b.binary('bit.or',b.binary('int.shl.checked',b.cast(z['count'],'u32'),b.const(16,'u32')),z['rc'])
    b.ret(result);b.end()

def build_source():
    b=G()
    emit_plan(b);emit_bank(b);emit_state(b);emit_numeric(b);emit_finish(b);emit_push(b);emit_begin(b);emit_step(b);emit_batch(b)
    return '\n'.join(b.lines)+'\n',b.bounds

def source_text():return build_source()[0]

def emit_state(b):
    c=b.fn('fb2_validate_state',[('p','readbuf'),('s','readbuf')],['read','trap'])
    c=b.guard(b.cmp('eq',b.op('buffer.len',[c['s']],'usize'),b.const(STATE_BYTES)),40,c)
    checks=[b.cmp('eq',b.ld(c['s'],at),b.cu(v)) for at,v in ((0,MAGIC_STATE),(8,2),(80,255),(88,0),(96,0),(104,0),(112,0),(120,0))]
    checks += [b.cmp('lt',b.ld(c['s'],32),b.cu(12)),b.cmp('lt',b.ld(c['s'],56),b.cu(3)),b.cmp('lt',b.ld(c['s'],48),b.cu(8192))]
    c=b.guard(b.all(*checks),41,c)
    root=b.ld(c['p'],b.add(b.const(104),b.mul(b.cast(b.ld(c['s'],56),'usize'),b.const(8))))
    c=b.guard(b.all(b.cmp('eq',b.ld(c['s'],64),root),b.cmp('eq',b.ld(c['s'],72),b.ld(c['p'],b.na(root)))),41,c)
    checks=[b.cmp('eq',b.ld(c['s'],d+8*j),b.ld(c['p'],a+8*j)) for d,a in ((128,128),(160,160),(192,416),(224,448)) for j in range(4)]
    c=b.guard(b.all(*checks),42,c)
    c['init']=b.cmp('eq',b.ld(c['s'],16),b.cu(1));c['frames']=b.choose(c['init'],b.cu(1),b.ld(c['s'],40))
    initok=b.all(c['init'],b.cmp('eq',b.ld(c['s'],24),b.cu(0)),b.cmp('eq',b.ld(c['s'],40),b.cu(0)),b.cmp('eq',b.ld(c['s'],48),b.cu(0)))
    stepok=b.all(b.cmp('eq',b.ld(c['s'],16),b.cu(2)),b.cmp('eq',b.ld(c['s'],24),b.cu(1)),b.cmp('ge',c['frames'],b.cu(1)),b.cmp('le',c['frames'],b.cu(7)),b.cmp('gt',b.ld(c['s'],48),b.cu(0)))
    c=b.guard(b.all(b.any(initok,stepok),b.cmp('le',b.add(c['frames'],b.ld(c['s'],72)),b.cu(7))),43,c)
    def frame(z):
        z['at']=b.fa(z['depth']);z['phase']=b.ld(z['s'],z['at']);z['node']=b.ld(z['s'],z['at'],8)
        z=b.guard(b.all(b.cmp('lt',z['node'],b.ld(z['p'],16)),b.cmp('le',z['phase'],b.cu(1)),b.cmp('eq',b.ld(z['s'],z['at'],32),b.cu(0)),b.cmp('eq',b.ld(z['s'],z['at'],40),b.cu(0))),44,z)
        z=b.guard(b.any(b.op('bool.not',[z['init']],'bool'),b.cmp('eq',z['phase'],b.cu(0))),44,z)
        z['na']=b.na(z['node']);z['tick']=b.ld(z['p'],z['na']);z['action']=b.ld(z['s'],z['at'],16);z['edge']=b.ld(z['s'],z['at'],24)
        z=b.guard(b.all(b.cmp('eq',z['tick'],b.add(b.ld(z['s'],72),b.cast(z['depth'],'u64'))),b.any(b.cmp('ne',z['depth'],b.const(0)),b.cmp('eq',z['node'],b.ld(z['s'],64)))),44,z)
        # All resumed parents have a valid cursor before any dynamic load/shift.
        entering,resuming,merged=b.label('enter_frame'),b.label('resume_frame'),b.label('frame_q');spec=[(k,x.typ) for k,x in z.items()]
        b.branch(b.cmp('eq',z['phase'],b.cu(0)),entering,list(z.values()),resuming,list(z.values()))
        v=b.block(entering,spec);v=b.guard(b.all(b.cmp('eq',v['action'],b.cu(0)),b.cmp('eq',v['edge'],b.cu(0))),46,v)
        v=b.zero(v,'s',b.add(v['at'],b.const(48)),b.add(v['at'],b.const(64)),46,2)
        v=b.zero(v,'s',b.add(v['at'],b.const(592)),b.add(v['at'],b.const(1216)),46,78)
        b.jump(merged,[v[k] for k,_ in spec])
        v=b.block(resuming,spec);v=b.guard(b.all(b.cmp('lt',v['tick'],b.cu(6)),b.cmp('ge',v['action'],b.cu(1)),b.cmp('le',v['action'],b.cu(3))),46,v)
        cnt=b.ld(v['p'],b.add(v['na'],b.add(b.const(16),b.mul(b.cast(v['action'],'usize'),b.const(8)))))
        v=b.guard(b.all(b.cmp('gt',cnt,b.cu(0)),b.cmp('le',v['edge'],cnt)),46,v)
        def val(w):
            at=b.choose(b.cmp('eq',w['v'],b.const(0)),b.add(w['at'],b.const(48)),b.add(w['at'],b.add(b.const(1104),b.mul(w['v'],b.const(16)))))
            lo=b.ld(w['s'],at,signed=True);hi=b.ld(w['s'],at,8,signed=True)
            w=b.guard(b.all(b.cmp('ge',lo,b.ci(-32*Q)),b.cmp('le',lo,hi),b.cmp('le',hi,b.ci(2*Q))),46,w)
            return w
        v=b.loop(v,'v',7,val,7)
        b.jump(merged,[v[k] for k,_ in spec]);z=b.block(merged,spec)
        # Nonterminal parent frames must name the exact next stack child.
        haschild,noch=b.label('check_child'),b.label('after_child');spec=[(k,x.typ) for k,x in z.items()]
        b.branch(b.cmp('lt',b.add(z['depth'],b.const(1)),b.cast(z['frames'],'usize')),haschild,list(z.values()),noch,list(z.values()))
        v=b.block(haschild,spec);v=b.guard(b.cmp('eq',v['phase'],b.cu(1)),44,v)
        cnt=b.ld(v['p'],b.add(v['na'],b.add(b.const(16),b.mul(b.cast(v['action'],'usize'),b.const(8)))))
        v=b.guard(b.cmp('lt',v['edge'],cnt),44,v)
        base=b.add(b.choose(b.cmp('gt',v['action'],b.cu(1)),b.ld(v['p'],v['na'],24),b.cu(0)),b.choose(b.cmp('gt',v['action'],b.cu(2)),b.ld(v['p'],v['na'],32),b.cu(0)))
        ea=b.add(v['na'],b.add(b.const(64),b.mul(b.cast(b.add(base,v['edge']),'usize'),b.const(16))))
        child=b.ld(v['s'],b.fa(b.add(v['depth'],b.const(1))),8)
        v=b.guard(b.cmp('eq',child,b.ld(v['p'],ea)),44,v);b.jump(noch,[v[k] for k,_ in spec]);z=b.block(noch,spec)
        z['width']=b.add(b.ci(33),b.mul(b.cast(z['depth'],'i64'),b.ci(2280)))
        def mass(v):
            v['sl']=b.ci(0);v['sh']=b.ci(0)
            v['limit']=b.add(v['width'],b.choose(b.cmp('eq',v['which'],b.const(0)),b.ci(0),b.ci(2212)))
            v['ma']=b.add(v['at'],b.choose(b.cmp('eq',v['which'],b.const(0)),b.const(64),b.const(592)))
            def elem(w):
                at=b.add(w['ma'],b.mul(w['j'],b.const(16)));w['lo']=b.ld(w['s'],at,signed=True);w['hi']=b.ld(w['s'],at,8,signed=True)
                good=b.all(b.cmp('ge',w['lo'],b.ci(0)),b.cmp('le',w['lo'],w['hi']),b.cmp('le',w['hi'],b.add(b.ci(Q),w['limit'])))
                rootq=b.all(b.cmp('eq',w['depth'],b.const(0)),b.cmp('eq',w['which'],b.const(0)))
                good=b.all(good,b.any(b.op('bool.not',[rootq],'bool'),b.cmp('le',w['hi'],b.add(w['lo'],b.ci(1)))))
                w=b.guard(good,45,w);w['sl']=b.add(w['sl'],w['lo']);w['sh']=b.add(w['sh'],w['hi']);del w['lo'];del w['hi'];return w
            v=b.loop(v,'j',33,elem,33)
            good=b.all(b.cmp('le',v['sl'],b.ci(Q)),b.cmp('le',b.sub(v['sh'],v['sl']),v['limit']))
            rootq=b.all(b.cmp('eq',v['depth'],b.const(0)),b.cmp('eq',v['which'],b.const(0)))
            good=b.all(good,b.any(b.op('bool.not',[rootq],'bool'),b.cmp('ge',v['sh'],b.ci(Q))))
            v=b.guard(good,45,v)
            for k in ('sl','sh','limit','ma'):del v[k]
            return v
        z=b.loop(z,'which',2,mass,2)
        # Disabled action slots must remain zero.
        for a in (1,2,3):
            lo=b.ld(z['s'],z['at'],1120+16*a);hi=b.ld(z['s'],z['at'],1128+16*a)
            z=b.guard(b.any(b.has(b.ld(z['p'],z['na'],8),a),b.all(b.cmp('eq',lo,b.cu(0)),b.cmp('eq',hi,b.cu(0)))),46,z)
        for k in ('at','phase','node','na','tick','action','edge','width'):del z[k]
        return z
    c=b.loop(c,'depth',b.cast(c['frames'],'usize'),frame,7)
    c=b.zero(c,'s',b.fa(c['frames']),STATE_BYTES,47,7*FRAME_BYTES//8)
    b.ret(b.const(0,'u32'));b.end()
