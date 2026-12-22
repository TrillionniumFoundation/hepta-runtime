# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate bounded Core v9 SSA, without executing candidate selection in Python."""
import json
from pathlib import Path

TARGET = 'wsp_bounded_select_v1'
MAGIC = int.from_bytes(b'WSPSEL1I', 'little')
OUT_MAGIC = int.from_bytes(b'WSPSEL1O', 'little')
U64 = (1 << 64) - 1
SIGN = 1 << 63
EXP = 0x7ff0000000000000

class Emit:
    def __init__(self):
        self.lines = ['hia-asm.v1 hepta.hia.program.v9 '+TARGET]
        self.serial = 0
        self.labels = {}
        self.env = {}
        self.unique = 0
    def fresh(self, typ):
        self.serial += 1
        return ('v'+str(self.serial), typ)
    def declare(self, label, names):
        self.labels[label] = list(names)
    def start(self, label):
        self.env = {name:self.fresh(typ) for name,typ in self.labels[label]}
        self.lines.append('block '+label+'('+','.join(v+':'+t for v,t in self.env.values())+')')
    def edge(self, label, env=None):
        env = self.env if env is None else env
        return label+'('+','.join(env[k][0] for k,t in self.labels[label])+')'
    def jump(self, label, env=None):
        self.lines.append('  jump '+self.edge(label,env))
    def branch(self, cond, yes, no, env=None):
        self.lines.append('  branch '+cond[0]+' '+self.edge(yes,env)+' '+self.edge(no,env))
    def op(self, typ, opcode, *args, attrs=None):
        result = self.fresh(typ)
        suffix = '' if attrs is None else ' '+json.dumps(attrs,separators=(',',':'))
        self.lines.append('  '+result[0]+':'+typ+' = '+opcode+'('+','.join(v[0] for v in args)+')'+suffix)
        return result
    def c(self, value, typ='u64'):
        return self.op(typ,'const',attrs={'value':value})
    def set(self, name, value):
        self.env[name] = value
        return value
    def cmp(self, mode, a, b): return self.op('bool','compare.'+mode,a,b)
    def both(self, *values):
        z = values[0]
        for v in values[1:]: z = self.op('bool','bool.and',z,v)
        return z
    def either(self,a,b): return self.op('bool','bool.or',a,b)
    def add(self,a,b): return self.op(a[1],'int.add.checked',a,b)
    def mul(self,a,b): return self.op(a[1],'int.mul.checked',a,b)
    def cast(self,a,typ='usize'): return self.op(typ,'int.cast',a,attrs={'mode':'wrap'})
    def load(self, offset):
        if isinstance(offset,int): offset=self.c(offset,'usize')
        return self.op('u64','buffer.load.u64.le',self.env['src'],offset)
    def store(self, offset, value):
        if isinstance(offset,int): offset=self.c(offset,'usize')
        self.lines.append('  _ = buffer.store.u64.le('+','.join(v[0] for v in (self.env['dst'],offset,value))+')')
    def fresh_label(self, prefix):
        self.unique += 1
        return prefix+'_'+str(self.unique)
    def carry(self): return [(n,v[1]) for n,v in self.env.items()]
    def guard(self, cond, error):
        nxt=self.fresh_label('guard')
        self.declare(nxt,self.carry())
        self.branch(cond,nxt,'error_'+str(error));self.start(nxt)
    def candidate_guard(self, cond, reason):
        ok,no=self.fresh_label('candidate_ok'),self.fresh_label('candidate_reject')
        sig=self.carry();self.declare(ok,sig);self.declare(no,sig)
        self.branch(cond,ok,no)
        self.start(no);self.set('reason',self.c(reason));self.jump('finish_candidate')
        self.start(ok)
    def finite(self,v):
        return self.cmp('ne',self.op('u64','bit.and',v,self.c(EXP)),self.c(EXP))
    def nonnegative(self,v):
        return self.either(self.cmp('eq',self.op('u64','bit.and',v,self.c(SIGN)),self.c(0)),
                           self.cmp('eq',self.op('u64','bit.and',v,self.c(SIGN-1)),self.c(0)))
    def order(self,name):
        # Canonicalize either zero before monotone IEEE-754 bit-key conversion.
        z,nz,done=[self.fresh_label(x) for x in ('zero','nonzero','ordered')]
        sig=self.carry()
        for label in (z,nz,done): self.declare(label,sig)
        cond=self.cmp('eq',self.op('u64','bit.and',self.env[name],self.c(SIGN-1)),self.c(0))
        self.branch(cond,z,nz)
        self.start(z);self.set(name,self.c(0));self.jump(done)
        self.start(nz);self.jump(done)
        self.start(done)
        v=self.env[name]
        negative=self.op('u64','int.shr.checked',v,self.c(63))
        mask=self.mul(negative,self.c(U64))
        mask=self.op('u64','bit.or',mask,self.c(SIGN))
        self.set(name,self.op('u64','bit.xor',v,mask))

def generate():
    g=Emit()
    sig=[('src','readbuf'),('dst','mutbuf')]
    g.declare('entry',sig)
    for e in range(2,7):g.declare('error_'+str(e),[])
    g.start('entry')
    fparams=','.join(v+':'+t for v,t in g.env.values())
    g.lines.insert(1,'fn '+TARGET+'('+fparams+') -> (u32) effects(read,write,trap) entry(entry)')
    g.set('inlen',g.op('usize','buffer.len',g.env['src']))
    g.set('outlen',g.op('usize','buffer.len',g.env['dst']))
    g.guard(g.cmp('ge',g.env['inlen'],g.c(128,'usize')),3)
    names=['magic','version','n','ranges','edits','words','floor','riskcap','normcap',
           'required','maxedit','reserved','batch0','batch1','reserved2','reserved3']
    for i,n in enumerate(names):g.set(n,g.load(8*i))
    g.guard(g.both(g.cmp('eq',g.env['magic'],g.c(MAGIC)),
        g.cmp('eq',g.env['version'],g.c(1)),g.cmp('eq',g.env['required'],g.c(15)),
        *(g.cmp('eq',g.env[n],g.c(0)) for n in ('reserved','reserved2','reserved3'))),2)
    g.guard(g.both(g.cmp('le',g.env['n'],g.c(32)),g.cmp('le',g.env['ranges'],g.c(32)),
        g.cmp('le',g.env['edits'],g.c(8192)),g.cmp('ge',g.env['words'],g.c(1)),
        g.cmp('le',g.env['words'],g.c(1048576)),g.cmp('le',g.env['maxedit'],g.c(8192))),4)
    g.guard(g.both(*(g.finite(g.env[n]) for n in ('floor','riskcap','normcap')),
        g.nonnegative(g.env['riskcap']),g.nonnegative(g.env['normcap'])),2)
    g.set('rangebase',g.add(g.c(128,'usize'),g.mul(g.cast(g.env['n']),g.c(64,'usize'))))
    g.set('editbase',g.add(g.env['rangebase'],g.mul(g.cast(g.env['ranges']),g.c(16,'usize'))))
    required_in=g.add(g.env['editbase'],g.mul(g.cast(g.env['edits']),g.c(8,'usize')))
    required_out=g.add(g.add(g.c(64,'usize'),g.mul(g.cast(g.env['n']),g.c(16,'usize'))),
                       g.mul(g.cast(g.env['edits']),g.c(16,'usize')))
    g.guard(g.both(g.cmp('eq',g.env['inlen'],required_in),g.cmp('eq',g.env['outlen'],required_out)),3)
    keep=['src','dst','n','ranges','edits','words','floor','riskcap','normcap','required','maxedit',
          'batch0','batch1','rangebase','editbase']
    g.env={n:g.env[n] for n in keep}
    for n in ('floor','riskcap','normcap'):g.order(n)
    base=g.carry()
    g.set('i',g.c(0));g.set('prevend',g.c(0))
    g.declare('ranges_loop',base+[('i','u64'),('prevend','u64')])
    g.declare('ranges_body',g.labels['ranges_loop'])
    g.declare('records_init',base)
    g.jump('ranges_loop')
    g.start('ranges_loop')
    g.branch(g.cmp('lt',g.env['i'],g.env['ranges']),'ranges_body','records_init')
    g.start('ranges_body')
    off=g.add(g.env['rangebase'],g.mul(g.cast(g.env['i']),g.c(16,'usize')))
    g.set('lo',g.load(off));g.set('hi',g.load(g.add(off,g.c(8,'usize'))))
    g.guard(g.both(g.cmp('lt',g.env['lo'],g.env['hi']),g.cmp('le',g.env['hi'],g.env['words']),
                  g.cmp('ge',g.env['lo'],g.env['prevend'])),5)
    g.set('prevend',g.env['hi']);g.set('i',g.add(g.env['i'],g.c(1)));g.jump('ranges_loop')
    g.start('records_init')
    for n in ('i','cursor','seen'):g.set(n,g.c(0))
    record=base+[('i','u64'),('cursor','u64'),('seen','u64')]
    g.declare('records_loop',record);g.declare('records_body',record);g.declare('records_done',record)
    g.jump('records_loop')
    g.start('records_loop');g.branch(g.cmp('lt',g.env['i'],g.env['n']),'records_body','records_done')
    g.start('records_body')
    off=g.add(g.c(128,'usize'),g.mul(g.cast(g.env['i']),g.c(64,'usize')))
    for name,delta in (('cid',0),('start',40),('count',48),('unused',56)):
        g.set(name,g.load(g.add(off,g.c(delta,'usize'))))
    g.guard(g.both(g.cmp('lt',g.env['cid'],g.c(64)),g.cmp('eq',g.env['unused'],g.c(0)),
          g.cmp('eq',g.env['start'],g.env['cursor']),g.cmp('le',g.env['count'],g.env['edits'])),6)
    g.set('nextcursor',g.add(g.env['start'],g.env['count']))
    g.set('idbit',g.op('u64','int.shl.checked',g.c(1),g.env['cid']))
    g.guard(g.both(g.cmp('le',g.env['nextcursor'],g.env['edits']),
                  g.cmp('eq',g.op('u64','bit.and',g.env['seen'],g.env['idbit']),g.c(0))),6)
    g.set('seen',g.op('u64','bit.or',g.env['seen'],g.env['idbit']))
    g.set('cursor',g.env['nextcursor']);g.set('i',g.add(g.env['i'],g.c(1)));g.jump('records_loop')
    g.start('records_done');g.guard(g.cmp('eq',g.env['cursor'],g.env['edits']),6)
    for n in ('i','bestvalue','bestrisk','beststart','bestcount','rejected','feasible'):g.set(n,g.c(0))
    for n in ('bestid','bestordinal'):g.set(n,g.c(U64))
    state=base+[(n,'u64') for n in ('i','bestid','bestordinal','bestvalue','bestrisk','beststart','bestcount','rejected','feasible')]
    g.declare('candidate_loop',state);g.declare('candidate_body',state);g.declare('write_header',state)
    g.declare('finish_candidate',state+[('cid','u64'),('reason','u64')])
    g.jump('candidate_loop')
    g.start('candidate_loop');g.branch(g.cmp('lt',g.env['i'],g.env['n']),'candidate_body','write_header')
    g.start('candidate_body')
    off=g.add(g.c(128,'usize'),g.mul(g.cast(g.env['i']),g.c(64,'usize')))
    for j,n in enumerate(('cid','flags','value','risk','norm','start','count')):
        g.set(n,g.load(g.add(off,g.c(8*j,'usize'))))
    g.candidate_guard(g.cmp('eq',g.env['flags'],g.env['required']),1)
    g.candidate_guard(g.both(*(g.finite(g.env[n]) for n in ('value','risk','norm'))),2)
    g.candidate_guard(g.both(g.nonnegative(g.env['risk']),g.nonnegative(g.env['norm'])),3)
    for n in ('value','risk','norm'):g.order(n)
    g.candidate_guard(g.cmp('ge',g.env['value'],g.env['floor']),4)
    g.candidate_guard(g.cmp('le',g.env['risk'],g.env['riskcap']),5)
    g.candidate_guard(g.cmp('le',g.env['norm'],g.env['normcap']),6)
    g.candidate_guard(g.cmp('ge',g.env['count'],g.c(1)),7)
    g.candidate_guard(g.cmp('le',g.env['count'],g.env['maxedit']),8)
    candidate=state+[(n,'u64') for n in ('cid','value','risk','start','count')]
    g.set('j',g.c(0));g.set('previous',g.c(0))
    edits=candidate+[('j','u64'),('previous','u64')]
    g.declare('edits_loop',edits);g.declare('edits_body',edits);g.declare('rank_candidate',candidate)
    g.jump('edits_loop')
    g.start('edits_loop');g.branch(g.cmp('lt',g.env['j'],g.env['count']),'edits_body','rank_candidate')
    g.start('edits_body')
    record_index=g.add(g.env['start'],g.env['j'])
    off=g.add(g.env['editbase'],g.mul(g.cast(record_index),g.c(8,'usize')))
    g.set('coord',g.load(off))
    g.candidate_guard(g.both(g.cmp('lt',g.env['coord'],g.env['words']),
          g.either(g.cmp('eq',g.env['j'],g.c(0)),g.cmp('gt',g.env['coord'],g.env['previous']))),9)
    g.set('ri',g.c(0))
    domain=edits+[('coord','u64'),('ri','u64')]
    g.declare('domain_loop',domain);g.declare('domain_body',domain);g.declare('domain_absent',domain)
    g.declare('edit_next',domain)
    g.jump('domain_loop')
    g.start('domain_loop');g.branch(g.cmp('lt',g.env['ri'],g.env['ranges']),'domain_body','domain_absent')
    g.start('domain_absent');g.set('reason',g.c(10));g.jump('finish_candidate')
    g.start('domain_body')
    off=g.add(g.env['rangebase'],g.mul(g.cast(g.env['ri']),g.c(16,'usize')))
    lo=g.load(off);hi=g.load(g.add(off,g.c(8,'usize')))
    contains=g.both(g.cmp('ge',g.env['coord'],lo),g.cmp('lt',g.env['coord'],hi))
    g.declare('domain_next',domain);g.branch(contains,'edit_next','domain_next')
    g.start('domain_next');g.set('ri',g.add(g.env['ri'],g.c(1)));g.jump('domain_loop')
    g.start('edit_next');g.set('previous',g.env['coord']);g.set('j',g.add(g.env['j'],g.c(1)));g.jump('edits_loop')
    g.start('rank_candidate')
    better_id=g.cmp('lt',g.env['cid'],g.env['bestid'])
    fewer=g.either(g.cmp('lt',g.env['count'],g.env['bestcount']),
            g.both(g.cmp('eq',g.env['count'],g.env['bestcount']),better_id))
    less_risk=g.either(g.cmp('lt',g.env['risk'],g.env['bestrisk']),
            g.both(g.cmp('eq',g.env['risk'],g.env['bestrisk']),fewer))
    more_value=g.either(g.cmp('gt',g.env['value'],g.env['bestvalue']),
            g.both(g.cmp('eq',g.env['value'],g.env['bestvalue']),less_risk))
    better=g.either(g.cmp('eq',g.env['bestid'],g.c(U64)),more_value)
    g.declare('take_candidate',candidate);g.declare('keep_candidate',candidate)
    g.branch(better,'take_candidate','keep_candidate')
    g.start('take_candidate')
    for a,b in (('bestid','cid'),('bestordinal','i'),('bestvalue','value'),('bestrisk','risk'),('beststart','start'),('bestcount','count')):g.set(a,g.env[b])
    g.set('reason',g.c(0));g.jump('finish_candidate')
    g.start('keep_candidate');g.set('reason',g.c(0));g.jump('finish_candidate')
    g.start('finish_candidate')
    off=g.add(g.c(64,'usize'),g.mul(g.cast(g.env['i']),g.c(16,'usize')))
    g.store(off,g.env['cid']);g.store(g.add(off,g.c(8,'usize')),g.env['reason'])
    g.set('idbit',g.op('u64','int.shl.checked',g.c(1),g.env['cid']))
    result_state=g.carry()
    for n in ('mark_feasible','mark_rejected','advance_candidate'):g.declare(n,result_state)
    g.branch(g.cmp('eq',g.env['reason'],g.c(0)),'mark_feasible','mark_rejected')
    g.start('mark_feasible');g.set('feasible',g.op('u64','bit.or',g.env['feasible'],g.env['idbit']));g.jump('advance_candidate')
    g.start('mark_rejected');g.set('rejected',g.op('u64','bit.or',g.env['rejected'],g.env['idbit']));g.jump('advance_candidate')
    g.start('advance_candidate');g.set('i',g.add(g.env['i'],g.c(1)));g.jump('candidate_loop')
    g.start('write_header')
    values=[g.c(OUT_MAGIC),g.env['bestid'],g.env['bestordinal'],g.env['bestcount'],
            g.env['rejected'],g.env['feasible'],g.env['batch0'],g.env['batch1']]
    for i,v in enumerate(values):g.store(8*i,v)
    g.declare('no_candidate',[]);g.set('j',g.c(0))
    selected=state+[('j','u64')]
    g.declare('inverse_loop',selected);g.declare('inverse_body',selected);g.declare('selected_done',[])
    g.branch(g.cmp('eq',g.env['bestid'],g.c(U64)),'no_candidate','inverse_loop')
    g.start('inverse_loop');g.branch(g.cmp('lt',g.env['j'],g.env['bestcount']),'inverse_body','selected_done')
    g.start('inverse_body')
    idx=g.add(g.env['beststart'],g.env['j'])
    coord=g.load(g.add(g.env['editbase'],g.mul(g.cast(idx),g.c(8,'usize'))))
    off=g.add(g.add(g.c(64,'usize'),g.mul(g.cast(g.env['n']),g.c(16,'usize'))),g.mul(g.cast(g.env['j']),g.c(16,'usize')))
    g.store(off,coord);g.store(g.add(off,g.c(8,'usize')),idx)
    g.set('j',g.add(g.env['j'],g.c(1)));g.jump('inverse_loop')
    for label,status in [('selected_done',0),('no_candidate',1)]+[('error_'+str(i),i) for i in range(2,7)]:
        g.start(label);v=g.c(status,'u32');g.lines.append('  ret('+v[0]+')')
    g.lines.append('end')
    return '\n'.join(g.lines)+'\n'

if __name__ == '__main__':
    import sys
    out=generate()
    if len(sys.argv)==2:
        with Path(sys.argv[1]).open('x') as f:f.write(out)
    else: print(out,end='')
