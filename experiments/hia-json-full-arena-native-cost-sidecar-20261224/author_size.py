"""New numerical-cost sidecar experiment; not an authority or installed route."""
from pathlib import Path
import re,sys
SRC,OUT=map(Path,sys.argv[1:3]);s=SRC.read_text()
s=s.replace('hia-asm.v1 hepta.hia.program.v9 json_arena_size','hia-asm.v1 hepta.hia.program.v9 json_full_arena_size_sidecar',1)
a=s.index('fn row_cost(');b=s.index('fn json_arena_size(',a);row=s[a:b];main=s[b:]
row=row.replace('base:u64,endpos:u64)', 'base:u64,endpos:u64,costs:readbuf)',2)
old='  value:u64 = call(arena,wire,kind,start,length,count,base,endpos) {"function":"value_cost"}'
pos=row.index(old);tail=row[pos+len(old):]
# Sidecar is separate exact per-row u64 numerical cost. It is generated
# by actual independent native classifier/number converter/writer stages.
new='''  stride_cost:u64 = const() {"value":8}
  cost_offset:u64 = int.mul.wrap(index,stride_cost)
  cost_pos:usize = int.cast(cost_offset) {"mode":"wrap"}
  payload:u64 = buffer.load.u64.le(costs,cost_pos)
  numeric_kind:u64 = const() {"value":3}
  numeric:bool = compare.eq(kind,numeric_kind)
  branch numeric numeric_row(arena,wire,index,parent,start,length,key,key_size,base,endpos,payload) other_row(arena,wire,index,parent,kind,start,length,key,key_size,count,base,endpos,payload)
block numeric_row(na:readbuf,nw:readbuf,ni:u64,np:u64,ns:u64,nl:u64,nk:u64,nks:u64,nb:u64,ne:u64,ncost:u64)
  wire_len:usize = buffer.len(nw)
  wire_n:u64 = int.cast(wire_len) {"mode":"wrap"}
  low:bool = compare.le(ns,wire_n)
  zero_num:u64 = const() {"value":0}
  nonempty:bool = compare.gt(nl,zero_num)
  low_and_nonempty:bool = bool.and(low,nonempty)
  branch low_and_nonempty numeric_range(na,ni,np,ns,nl,nk,nks,nb,ne,ncost,wire_n) invalid_row(na)
block numeric_range(ra:readbuf,ri:u64,rp:u64,rs:u64,rl:u64,rk:u64,rks:u64,rb:u64,re:u64,rcost:u64,rn:u64)
  left:u64 = int.sub.wrap(rn,rs)
  fits:bool = compare.le(rl,left)
  minimum:u64 = const() {"value":1}
  maximum:u64 = const() {"value":32}
  clow:bool = compare.ge(rcost,minimum)
  chigh:bool = compare.le(rcost,maximum)
  cboth:bool = bool.and(clow,chigh)
  good:bool = bool.and(fits,cboth)
  branch good merge(ra,ri,rp,rk,rks,rb,re,rcost) invalid_row(ra)
block other_row(oa:readbuf,ow:readbuf,oi:u64,op:u64,okind:u64,os:u64,ol:u64,ok:u64,oks:u64,oc:u64,ob:u64,oe:u64,ocost:u64)
  zero_other:u64 = const() {"value":0}
  empty_cost:bool = compare.eq(ocost,zero_other)
  branch empty_cost ordinary(oa,ow,oi,op,okind,os,ol,ok,oks,oc,ob,oe) invalid_row(oa)
block ordinary(aa:readbuf,aw:readbuf,ai:u64,ap:u64,akind:u64,as_:u64,al:u64,ak:u64,aks:u64,ac:u64,ab:u64,ae:u64)
  ordinary_value:u64 = call(aa,aw,akind,as_,al,ac,ab,ae) {"function":"value_cost"}
  jump merge(aa,ai,ap,ak,aks,ab,ae,ordinary_value)
block merge(ma:readbuf,mi:u64,mp:u64,mk:u64,mks:u64,mb:u64,me:u64,value:u64)'''
# Reuse original key calculation and exact sentinel handling.
tail=tail.replace('call(arena,index,parent,key,key_size,base,endpos)','call(ma,mi,mp,mk,mks,mb,me)')
tail=tail.replace('\nend\n','\nblock invalid_row(xa:readbuf)\n  bad_row:u64 = const() {"value":18446744073709551615}\n  ret(bad_row)\nend\n')
row=row[:pos]+new+tail
main=main.replace('fn json_arena_size(arena:readbuf,wire:readbuf)','fn json_full_arena_size(arena:readbuf,wire:readbuf,sid_entry:readbuf)')
main=main.replace('5208772604367785521','5208772604367785522')
main=main.replace('  ver_ok:bool = compare.eq(version,one)','  two_ver:u64 = const() {"value":2}\n  ver_ok:bool = compare.eq(version,two_ver)')
main=main.replace('  good:bool = bool.and(ab_ok,cd_ok)','''  good_base:bool = bool.and(ab_ok,cd_ok)
  side_stride:u64 = const() {"value":8}
  side_expected:u64 = int.mul.wrap(count,side_stride)
  side_len:usize = buffer.len(sid_header)
  side_n:u64 = int.cast(side_len) {"mode":"wrap"}
  side_ok:bool = compare.eq(side_expected,side_n)
  good:bool = bool.and(good_base,side_ok)''')
# Carry the unchanged borrowed readbuf through each basic block. Original branch
# targets and all original numeric/check operations remain unmodified.
lines=[];current=None
for l in main.splitlines():
 if l.startswith('block '):
  current=l[6:l.index('(')];l=l[:-1]+',sid_'+current+':readbuf)'
 elif l.startswith('  branch ') or l.startswith('  jump '):
  assert current
  l=re.sub(r'([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\)',lambda m:m.group(1)+'('+m.group(2)+((',' if m.group(2) else '')+'sid_'+current)+')',l)
 elif ' {"function":"row_cost"}' in l:
  l=l.replace(') {"function":"row_cost"}',',sid_'+current+') {"function":"row_cost"}')
 lines.append(l)
main='\n'.join(lines)+'\n'
OUT.write_text(s[:a]+row+main)
