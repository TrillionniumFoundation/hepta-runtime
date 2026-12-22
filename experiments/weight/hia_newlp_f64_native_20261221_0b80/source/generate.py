"""Direct HIA binary64 residual85 gate, Q6 passthrough and legal first argmax."""
from hia_builder import Builder
TARGET='hia_residual85_f64_alpha1_v1'
MAGIC=int.from_bytes(b'HWSPGAT1','little')
OUT_MAGIC=int.from_bytes(b'HWSPGAO1','little')
EXP=0x7ff0000000000000
SIGN=0x8000000000000000
ABS=0x7fffffffffffffff
ONE=0x3ff0000000000000
MAX_N=512
IN_RECORD=736
OUT_RECORD=1440

def source_text():
 b=Builder();b.lines[0]='hia-asm.v1 hepta.hia.program.fp64_words_research.v1 residual85_f64_alpha1_v1'
 spec=[('g','readbuf'),('out','mutbuf')];common=spec+[('n','usize')]
 vals=lambda c,shape:[c[k] for k,_ in shape]
 store=lambda g,at,w:b.op('buffer.store.u64.le',[g,at,w])
 finite=lambda w:b.cmp('ne',b.binary('bit.and',w,b.const(EXP,'u64')),b.const(EXP,'u64'))
 inrow=lambda i:b.add(b.const(760),b.mul(i,b.const(IN_RECORD)))
 outrow=lambda i:b.add(b.const(64),b.mul(i,b.const(OUT_RECORD)))
 c=b.fn(TARGET,spec,['read','write','trap'])
 c['glen']=b.op('buffer.len',[c['g']],'usize');c['olen']=b.op('buffer.len',[c['out']],'usize')
 c=b.guard(b.cmp('ge',c['glen'],b.const(64)),1,c)
 for key,off in [('magic',0),('version',8),('nw',16),('parameters',24),('is',32),('os',40),('width',48),('reserved',56)]:c[key]=b.load(c['g'],b.const(off))
 c=b.guard(b.all(*[b.cmp('eq',c[k],b.const(v,'u64')) for k,v in [('magic',MAGIC),('version',1),('parameters',696),('is',IN_RECORD),('os',OUT_RECORD),('width',85),('reserved',0)]]),2,c)
 c=b.guard(b.all(b.cmp('ge',c['nw'],b.const(1,'u64')),b.cmp('le',c['nw'],b.const(MAX_N,'u64'))),3,c)
 c['n']=b.cast(c['nw'],'usize')
 c=b.guard(b.all(b.cmp('eq',c['glen'],b.add(b.const(760),b.mul(c['n'],b.const(IN_RECORD)))),b.cmp('eq',c['olen'],b.add(b.const(64),b.mul(c['n'],b.const(OUT_RECORD))))),1,c)
 # Complete input preflight before any output mutation.
 par=common+[('k','usize')];b.jump('param_loop',vals(c,common)+[b.const(0)])
 c=b.block('param_loop',par)
 b.branch(b.cmp('lt',c['k'],b.const(87)),'param_check',vals(c,par),'alpha_check',vals(c,common))
 c=b.block('param_check',par);word=b.load(c['g'],b.add(b.const(64),b.mul(c['k'],b.const(8))))
 c=b.guard(finite(word),4,c);b.jump('param_loop',vals(c,common)+[b.add(c['k'],b.const(1))])
 c=b.block('alpha_check',common);c=b.guard(b.cmp('eq',b.load(c['g'],b.const(752)),b.const(ONE,'u64')),5,c)
 scan=common+[('i','usize')];b.jump('scan_rows',vals(c,common)+[b.const(0)])
 c=b.block('scan_rows',scan);b.branch(b.cmp('lt',c['i'],c['n']),'scan_init',vals(c,scan),'initialize',vals(c,common))
 c=b.block('scan_init',scan);floats=scan+[('k','usize')];b.jump('scan_floats',vals(c,scan)+[b.const(0)])
 c=b.block('scan_floats',floats);b.branch(b.cmp('lt',c['k'],b.const(91)),'check_float',vals(c,floats),'check_mask',vals(c,scan))
 c=b.block('check_float',floats);word=b.load(c['g'],b.add(inrow(c['i']),b.mul(c['k'],b.const(8))))
 c=b.guard(finite(word),6,c);b.jump('scan_floats',vals(c,scan)+[b.add(c['k'],b.const(1))])
 c=b.block('check_mask',scan);mask=b.load(c['g'],inrow(c['i']),728)
 c=b.guard(b.all(b.cmp('ge',mask,b.const(1,'u64')),b.cmp('le',mask,b.const(63,'u64'))),7,c)
 b.jump('scan_rows',vals(c,common)+[b.add(c['i'],b.const(1))])
 c=b.block('initialize',common)
 for off,value in [(0,OUT_MAGIC),(8,1),(24,OUT_RECORD),(32,0),(40,85),(48,171),(56,0)]:store(c['out'],b.const(off),b.const(value,'u64'))
 store(c['out'],b.const(16),b.cast(c['n'],'u64'))
 row=common+[('i','usize'),('active_count','u64')]
 b.jump('rows',vals(c,common)+[b.const(0),b.const(0,'u64')])
 c=b.block('rows',row);b.branch(b.cmp('lt',c['i'],c['n']),'dot_init',vals(c,row),'finish',[c['out'],c['active_count']])
 c=b.block('dot_init',row);dot=row+[('k','usize'),('z','u64')]
 b.jump('dot_loop',vals(c,row)+[b.const(0),b.const(0,'u64')])
 c=b.block('dot_loop',dot);b.branch(b.cmp('lt',c['k'],b.const(85)),'dot_one',vals(c,dot),'add_bias',vals(c,row)+[c['z']])
 c=b.block('dot_one',dot)
 direction=b.load(c['g'],b.add(b.const(64),b.mul(c['k'],b.const(8))))
 x=b.load(c['g'],b.add(inrow(c['i']),b.mul(c['k'],b.const(8))))
 c['product']=b.op('f64.bits.mul.rne',[direction,x],'u64');c=b.guard(finite(c['product']),8,c)
 c['next_z']=b.op('f64.bits.add.rne',[c['z'],c['product']],'u64');c=b.guard(finite(c['next_z']),8,c)
 at=b.add(outrow(c['i']),b.add(b.const(72),b.mul(c['k'],b.const(16))))
 store(c['out'],at,c['product']);store(c['out'],b.add(at,b.const(8)),c['next_z'])
 b.jump('dot_loop',vals(c,row)+[b.add(c['k'],b.const(1)),c['next_z']])
 with_z=row+[('z','u64')];c=b.block('add_bias',with_z)
 c['biased']=b.op('f64.bits.add.rne',[c['z'],b.load(c['g'],b.const(744))],'u64');c=b.guard(finite(c['biased']),8,c)
 store(c['out'],b.add(outrow(c['i']),b.const(1432)),c['biased'])
 store(c['out'],b.add(outrow(c['i']),b.const(48)),c['biased'])
 positive=b.all(b.cmp('eq',b.binary('bit.and',c['biased'],b.const(SIGN,'u64')),b.const(0,'u64')),b.cmp('ne',b.binary('bit.and',c['biased'],b.const(ABS,'u64')),b.const(0,'u64')))
 b.branch(positive,'active',vals(c,row)+[c['biased']],'inactive',vals(c,row))
 c=b.block('active',with_z)
 c['gain']=b.op('f64.bits.mul.rne',[b.load(c['g'],b.const(752)),c['z']],'u64');c=b.guard(finite(c['gain']),8,c)
 c['q1']=b.op('f64.bits.add.rne',[b.load(c['g'],inrow(c['i']),688),c['gain']],'u64');c=b.guard(finite(c['q1']),8,c)
 write=row+[('q1','u64'),('active','u64')]
 b.jump('copy_init',vals(c,common)+[c['i'],b.add(c['active_count'],b.const(1,'u64')),c['q1'],b.const(1,'u64')])
 c=b.block('inactive',row);b.jump('copy_init',vals(c,row)+[b.load(c['g'],inrow(c['i']),688),b.const(0,'u64')])
 c=b.block('copy_init',write);copy=write+[('k','usize')];b.jump('copy_q',vals(c,write)+[b.const(0)])
 c=b.block('copy_q',copy);b.branch(b.cmp('lt',c['k'],b.const(6)),'copy_word',vals(c,copy),'argmax_init',vals(c,write))
 c=b.block('copy_word',copy);parent=b.load(c['g'],b.add(inrow(c['i']),b.add(b.const(680),b.mul(c['k'],b.const(8)))))
 word=b.op('select',[b.cmp('eq',c['k'],b.const(1)),c['q1'],parent],'u64')
 store(c['out'],b.add(outrow(c['i']),b.mul(c['k'],b.const(8))),word)
 b.jump('copy_q',vals(c,write)+[b.add(c['k'],b.const(1))])
 c=b.block('argmax_init',write);store(c['out'],b.add(outrow(c['i']),b.const(64)),c['active'])
 arg=row+[('mask','u64'),('j','usize'),('have','bool'),('best','u64'),('action','u64')]
 b.jump('argmax',vals(c,row)+[b.load(c['g'],inrow(c['i']),728),b.const(0),b.const(False,'bool'),b.const(0,'u64'),b.const(0,'u64')])
 c=b.block('argmax',arg);b.branch(b.cmp('lt',c['j'],b.const(6)),'argmax_one',vals(c,arg),'next_row',vals(c,row)+[c['action']])
 c=b.block('argmax_one',arg);word=b.load(c['out'],b.add(outrow(c['i']),b.mul(c['j'],b.const(8))))
 mag=b.binary('bit.and',word,b.const(ABS,'u64'))
 norm=b.op('select',[b.cmp('eq',mag,b.const(0,'u64')),b.const(0,'u64'),word],'u64')
 nonnegative=b.cmp('eq',b.binary('bit.and',norm,b.const(SIGN,'u64')),b.const(0,'u64'))
 key=b.op('select',[nonnegative,b.binary('bit.xor',norm,b.const(SIGN,'u64')),b.op('bit.not',[norm],'u64')],'u64')
 bit=b.binary('bit.and',b.binary('int.shr.checked',c['mask'],b.cast(c['j'],'u64')),b.const(1,'u64'))
 legal=b.cmp('eq',bit,b.const(1,'u64'))
 replace=b.all(legal,b.any(b.op('bool.not',[c['have']],'bool'),b.cmp('gt',key,c['best'])))
 best=b.op('select',[replace,key,c['best']],'u64');action=b.op('select',[replace,b.cast(c['j'],'u64'),c['action']],'u64')
 b.jump('argmax',vals(c,row)+[c['mask'],b.add(c['j'],b.const(1)),b.any(c['have'],legal),best,action])
 c=b.block('next_row',row+[('action','u64')]);store(c['out'],b.add(outrow(c['i']),b.const(56)),c['action'])
 b.jump('rows',vals(c,common)+[b.add(c['i'],b.const(1)),c['active_count']])
 c=b.block('finish',[('out','mutbuf'),('active_count','u64')])
 store(c['out'],b.const(32),c['active_count']);store(c['out'],b.const(56),b.const(1,'u64'))
 b.ret(b.const(0,'u32'));b.end();return '\n'.join(b.lines)+'\n'
