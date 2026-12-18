"""Generate explicit integer HIA source; this generator never evaluates a graph."""
from pathlib import Path
import json

class V:
 def __init__(self,name,typ):self.name,self.typ=name,typ
class Builder:
 def __init__(self):self.lines=['hia-asm.v1 hepta.hia.program.v9 positive_reachability_v1'];self.serial=0;self.labels=0
 def fresh(self,typ):
  self.serial+=1;return V('v'+str(self.serial),typ)
 def names(self,values):return ','.join(v.name for v in values)
 def decl(self,values):return ','.join(v.name+':'+v.typ for v in values)
 def fn(self,name,spec,effects):
  self.errors=set();c={k:self.fresh(t) for k,t in spec}
  self.lines.append('fn '+name+'('+self.decl(c.values())+') -> (u32) effects('+','.join(effects)+') entry(entry)')
  self.lines.append('block entry('+self.decl(c.values())+')');return c
 def block(self,label,spec):
  c={k:self.fresh(t) for k,t in spec};self.lines.append('block '+label+'('+self.decl(c.values())+')');return c
 def op(self,op,args,typ=None,attrs=None):
  v=None if typ is None else self.fresh(typ);left='_' if v is None else v.name+':'+v.typ
  self.lines.append('  '+left+' = '+op+'('+self.names(args)+')'+(' '+json.dumps(attrs,separators=(',',':')) if attrs is not None else ''));return v
 def const(self,value,typ='usize'):return self.op('const',[],typ,{'value':value})
 def binary(self,op,a,b):return self.op(op,[a,b],a.typ)
 def add(self,a,b):return self.binary('int.add.checked',a,b)
 def mul(self,a,b):return self.binary('int.mul.checked',a,b)
 def cast(self,x,typ):return self.op('int.cast',[x],typ,{'mode':'wrap'})
 def cmp(self,op,a,b):return self.op('compare.'+op,[a,b],'bool')
 def combine(self,op,values):
  answer=values[0]
  for value in values[1:]:answer=self.op('bool.'+op,[answer,value],'bool')
  return answer
 def all(self,*values):return self.combine('and',values)
 def any(self,*values):return self.combine('or',values)
 def call(self,name,args):return self.op('call',args,'u32',{'function':name})
 def jump(self,label,args):self.lines.append('  jump '+label+'('+self.names(args)+')')
 def branch(self,test,yes,ya,no,na):self.lines.append('  branch '+test.name+' '+yes+'('+self.names(ya)+') '+no+'('+self.names(na)+')')
 def ret(self,value):self.lines.append('  ret('+value.name+')')
 def guard(self,test,code,c):
  self.labels+=1;label='guard_'+str(self.labels);self.errors.add(code)
  self.branch(test,label,list(c.values()),'error_'+str(code),[])
  return self.block(label,[(k,v.typ) for k,v in c.items()])
 def load(self,g,at,field=0):
  if field:at=self.add(at,self.const(field))
  return self.op('buffer.load.u64.le',[g,at],'u64')
 def node(self,g,i,field):return self.load(g,self.add(self.const(64),self.mul(i,self.const(40))),field)
 def edge(self,g,base,i,field):return self.load(g,self.add(base,self.mul(i,self.const(24))),field)
 def end(self):
  for code in sorted(self.errors):self.block('error_'+str(code),[]);self.ret(self.const(code,'u32'))
  self.lines.append('end')

b=Builder()
c=b.fn('validate_node',[('g','readbuf'),('i','usize'),('e','u64'),('previous','u64')],['read','trap'])
for k,offset in [('action',0),('mask',8),('begin',16),('end',24),('tick',32)]:c[k]=b.node(c['g'],c['i'],offset)
c=b.guard(b.all(b.cmp('lt',c['action'],b.const(6,'u64')),b.cmp('gt',c['mask'],b.const(0,'u64')),b.cmp('lt',c['mask'],b.const(64,'u64')),b.cmp('le',c['tick'],b.const(6,'u64'))),3,c)
selected=b.binary('bit.and',b.binary('int.shr.checked',c['mask'],c['action']),b.const(1,'u64'))
c=b.guard(b.cmp('ne',selected,b.const(0,'u64')),3,c)
c=b.guard(b.all(b.cmp('eq',c['begin'],c['previous']),b.cmp('le',c['begin'],c['end']),b.cmp('le',c['end'],c['e'])),4,c)
b.ret(b.const(0,'u32'));b.end()

c=b.fn('mark_reachable',[('out','mutbuf'),('i','usize')],['read','write','trap'])
at=b.binary('int.div.checked',c['i'],b.const(8));shift=b.binary('int.rem.checked',c['i'],b.const(8))
mask=b.cast(b.binary('int.shl.checked',b.const(1),shift),'u8');old=b.op('buffer.load',[c['out'],at],'u8')
b.op('buffer.store',[c['out'],at,b.binary('bit.or',old,mask)]);b.ret(b.const(0,'u32'));b.end()

c=b.fn('is_reachable',[('view','readbuf'),('i','usize')],['read','trap'])
at=b.binary('int.div.checked',c['i'],b.const(8));shift=b.binary('int.rem.checked',c['i'],b.const(8))
mask=b.cast(b.binary('int.shl.checked',b.const(1),shift),'u8');old=b.op('buffer.load',[c['view'],at],'u8')
b.ret(b.cast(b.binary('bit.and',old,mask),'u32'));b.end()

c=b.fn('propagate_node',[('g','readbuf'),('out','mutbuf'),('i','usize'),('base','usize')],['read','write','trap'])
c['action']=b.node(c['g'],c['i'],0)
terminal=b.any(b.cmp('eq',c['action'],b.const(0,'u64')),b.cmp('ge',c['action'],b.const(4,'u64')))
b.branch(terminal,'done',[],'start',list(c.values()))
c=b.block('start',[('g','readbuf'),('out','mutbuf'),('i','usize'),('base','usize'),('action','u64')])
begin=b.cast(b.node(c['g'],c['i'],16),'usize');end=b.cast(b.node(c['g'],c['i'],24),'usize')
loop=[('g','readbuf'),('out','mutbuf'),('base','usize'),('action','u64'),('at','usize'),('end','usize')]
b.jump('walk',[c['g'],c['out'],c['base'],c['action'],begin,end])
c=b.block('walk',loop);b.branch(b.cmp('lt',c['at'],c['end']),'read',list(c.values()),'done',[])
c=b.block('read',loop);a=b.edge(c['g'],c['base'],c['at'],0);p=b.edge(c['g'],c['base'],c['at'],16)
positive=b.cmp('ne',b.binary('bit.and',p,b.const(0x7fffffffffffffff,'u64')),b.const(0,'u64'))
b.branch(b.all(b.cmp('eq',a,c['action']),positive),'mark',list(c.values()),'advance',list(c.values()))
c=b.block('mark',loop);child=b.cast(b.edge(c['g'],c['base'],c['at'],8),'usize');b.call('mark_reachable',[c['out'],child]);b.jump('advance',list(c.values()))
c=b.block('advance',loop);b.jump('walk',[c['g'],c['out'],c['base'],c['action'],b.add(c['at'],b.const(1)),c['end']])
b.block('done',[]);b.ret(b.const(0,'u32'));b.end()

c=b.fn('validate_edges',[('g','readbuf'),('i','usize'),('n','u64'),('base','usize')],['read','trap'])
for k,offset in [('mask',8),('begin',16),('end',24),('tick',32)]:c[k]=b.node(c['g'],c['i'],offset)
loop=[('g','readbuf'),('i','usize'),('n','u64'),('base','usize'),('mask','u64'),('tick','u64'),('at','usize'),('end','usize'),('previous_action','u64'),('previous_child','u64'),('seen','u64')]
b.jump('edge_loop',[c['g'],c['i'],c['n'],c['base'],c['mask'],c['tick'],b.cast(c['begin'],'usize'),b.cast(c['end'],'usize'),b.const(0,'u64'),b.const(0,'u64'),b.const(0,'u64')])
c=b.block('edge_loop',loop);b.branch(b.cmp('lt',c['at'],c['end']),'edge_read',list(c.values()),'edge_done',[c['mask'],c['seen']])
c=b.block('edge_read',loop)
for k,offset in [('action',0),('child',8),('probability',16)]:c[k]=b.edge(c['g'],c['base'],c['at'],offset)
c=b.guard(b.all(b.cmp('ge',c['action'],b.const(1,'u64')),b.cmp('le',c['action'],b.const(3,'u64'))),5,c)
present=b.binary('bit.and',b.binary('int.shr.checked',c['mask'],c['action']),b.const(1,'u64'))
c=b.guard(b.cmp('ne',present,b.const(0,'u64')),5,c)
c=b.guard(b.all(b.cmp('gt',c['child'],b.cast(c['i'],'u64')),b.cmp('lt',c['child'],c['n'])),6,c)
child_tick=b.node(c['g'],b.cast(c['child'],'usize'),32)
c=b.guard(b.cmp('eq',child_tick,b.add(c['tick'],b.const(1,'u64'))),6,c)
ordered=b.any(b.cmp('gt',c['action'],c['previous_action']),b.all(b.cmp('eq',c['action'],c['previous_action']),b.cmp('gt',c['child'],c['previous_child'])))
c=b.guard(ordered,9,c)
exponent=b.binary('bit.and',c['probability'],b.const(0x7ff0000000000000,'u64'))
c=b.guard(b.cmp('ne',exponent,b.const(0x7ff0000000000000,'u64')),7,c)
magnitude=b.binary('bit.and',c['probability'],b.const(0x7fffffffffffffff,'u64'))
nonnegative=b.cmp('lt',c['probability'],b.const(0x8000000000000000,'u64'))
c=b.guard(b.any(nonnegative,b.cmp('eq',magnitude,b.const(0,'u64'))),8,c)
seen=b.binary('bit.or',c['seen'],b.binary('int.shl.checked',b.const(1,'u64'),c['action']))
b.jump('edge_loop',[c['g'],c['i'],c['n'],c['base'],c['mask'],c['tick'],b.add(c['at'],b.const(1)),c['end'],c['action'],c['child'],seen])
c=b.block('edge_done',[('mask','u64'),('seen','u64')]);wanted=b.binary('bit.and',c['mask'],b.const(14,'u64'));c=b.guard(b.cmp('eq',wanted,c['seen']),10,c)
b.ret(b.const(0,'u32'));b.end()

c=b.fn('hia_positive_reachability_v1',[('g','readbuf'),('out','mutbuf')],['read','write','trap'])
c['input_len']=b.op('buffer.len',[c['g']],'usize');c['output_len']=b.op('buffer.len',[c['out']],'usize')
c=b.guard(b.cmp('ge',c['input_len'],b.const(64)),2,c)
for k,offset in [('magic',0),('version',8),('n',16),('e',24),('root',32),('horizon',40),('node_width',48),('edge_width',56)]:c[k]=b.load(c['g'],b.const(offset))
meta=b.all(b.cmp('eq',c['magic'],b.const(int.from_bytes(b'HREACH01','little'),'u64')),b.cmp('eq',c['version'],b.const(1,'u64')),b.cmp('eq',c['horizon'],b.const(6,'u64')),b.cmp('eq',c['node_width'],b.const(40,'u64')),b.cmp('eq',c['edge_width'],b.const(24,'u64')))
c=b.guard(meta,1,c)
c=b.guard(b.all(b.cmp('ge',c['n'],b.const(1,'u64')),b.cmp('le',c['n'],b.const(4096,'u64')),b.cmp('le',c['e'],b.const(16384,'u64')),b.cmp('lt',c['root'],c['n'])),2,c)
# Only now may dimension-dependent arithmetic occur.
c['base']=b.add(b.const(64,'u64'),b.mul(c['n'],b.const(40,'u64')))
expected=b.add(c['base'],b.mul(c['e'],b.const(24,'u64')))
out_expected=b.binary('int.div.checked',b.add(c['n'],b.const(7,'u64')),b.const(8,'u64'))
c=b.guard(b.all(b.cmp('eq',b.cast(c['input_len'],'u64'),expected),b.cmp('eq',b.cast(c['output_len'],'u64'),out_expected)),2,c)
node_loop=[('g','readbuf'),('out','mutbuf'),('n','usize'),('e','u64'),('root','usize'),('base','usize'),('i','usize'),('previous','u64')]
b.jump('nodes',[c['g'],c['out'],b.cast(c['n'],'usize'),c['e'],b.cast(c['root'],'usize'),b.cast(c['base'],'usize'),b.const(0),b.const(0,'u64')])
c=b.block('nodes',node_loop);b.branch(b.cmp('lt',c['i'],c['n']),'node_check',list(c.values()),'nodes_done',list(c.values()))
c=b.block('node_check',node_loop);status=b.call('validate_node',[c['g'],c['i'],c['e'],c['previous']])
b.branch(b.cmp('eq',status,b.const(0,'u32')),'node_advance',list(c.values()),'failure',[status])
c=b.block('node_advance',node_loop);previous=b.node(c['g'],c['i'],24)
b.jump('nodes',[c['g'],c['out'],c['n'],c['e'],c['root'],c['base'],b.add(c['i'],b.const(1)),previous])
c=b.block('nodes_done',node_loop);c=b.guard(b.cmp('eq',c['previous'],c['e']),4,c)
edge_loop=[('g','readbuf'),('out','mutbuf'),('n','usize'),('root','usize'),('base','usize'),('i','usize')]
b.jump('edges',[c['g'],c['out'],c['n'],c['root'],c['base'],b.const(0)])
c=b.block('edges',edge_loop);b.branch(b.cmp('lt',c['i'],c['n']),'edge_check',list(c.values()),'initialize',list(c.values()))
c=b.block('edge_check',edge_loop);status=b.call('validate_edges',[c['g'],c['i'],b.cast(c['n'],'u64'),c['base']])
b.branch(b.cmp('eq',status,b.const(0,'u32')),'edge_advance',list(c.values()),'failure',[status])
c=b.block('edge_advance',edge_loop);b.jump('edges',[c['g'],c['out'],c['n'],c['root'],c['base'],b.add(c['i'],b.const(1))])
# First output access is here, after every node and every edge was admitted.
c=b.block('initialize',edge_loop);b.op('buffer.fill',[c['out'],b.const(0,'u8')]);b.call('mark_reachable',[c['out'],c['root']])
reach_loop=[('g','readbuf'),('out','mutbuf'),('n','usize'),('base','usize'),('i','usize')]
b.jump('reachable',[c['g'],c['out'],c['n'],c['base'],b.const(0)])
c=b.block('reachable',reach_loop);b.branch(b.cmp('lt',c['i'],c['n']),'reachable_check',list(c.values()),'success',[])
c=b.block('reachable_check',reach_loop);present=b.call('is_reachable',[c['out'],c['i']])
b.branch(b.cmp('ne',present,b.const(0,'u32')),'propagate',list(c.values()),'advance',list(c.values()))
c=b.block('propagate',reach_loop);b.call('propagate_node',[c['g'],c['out'],c['i'],c['base']]);b.jump('advance',list(c.values()))
c=b.block('advance',reach_loop);b.jump('reachable',[c['g'],c['out'],c['n'],c['base'],b.add(c['i'],b.const(1))])
c=b.block('failure',[('status','u32')]);b.ret(c['status'])
b.block('success',[]);b.ret(b.const(0,'u32'));b.end()

if __name__=='__main__':
 path=Path(__file__).with_name('positive_reachability.hepta')
 path.write_text('\n'.join(b.lines)+'\n')
 print(json.dumps({'source':str(path),'lines':len(b.lines),'ssa_values':b.serial,'operation_lines':sum(' = ' in line for line in b.lines),'compiler_invocations':0,'native_invocations':0,'graph_evaluations':0}))
