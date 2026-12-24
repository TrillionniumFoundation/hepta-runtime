from pathlib import Path
import sys
SRC,OUT=map(Path,sys.argv[1:3]);s=SRC.read_text()
old='''fn json_number_kind(wire:readbuf) -> (u32) effects(read,trap) entry(entry)
block entry(wire:readbuf)
  n:usize = buffer.len(wire)
  z:usize = const() {"value":0}
  nonempty:bool = compare.gt(n,z)
  branch nonempty first(wire,n,z) invalid(wire)'''
new='''fn json_number_kind_span(wire:readbuf,start:u64,length:u64) -> (u32) effects(read,trap) entry(entry)
block entry(wire:readbuf,start:u64,length:u64)
  span_bytes:usize = buffer.len(wire)
  span_total:u64 = int.cast(span_bytes) {"mode":"wrap"}
  span_low:bool = compare.le(start,span_total)
  span_zero:u64 = const() {"value":0}
  span_nonempty:bool = compare.gt(length,span_zero)
  span_begin:bool = bool.and(span_low,span_nonempty)
  branch span_begin span_range(wire,start,length,span_total) invalid(wire)
block span_range(sv:readbuf,ss:u64,sl:u64,st:u64)
  span_left:u64 = int.sub.wrap(st,ss)
  span_fits:bool = compare.le(sl,span_left)
  branch span_fits span_enter(sv,ss,sl) invalid(sv)
block span_enter(ev:readbuf,estart:u64,elen:u64)
  eend:u64 = int.add.wrap(estart,elen)
  span_start_i:usize = int.cast(estart) {"mode":"wrap"}
  span_end_i:usize = int.cast(eend) {"mode":"wrap"}
  jump first(ev,span_end_i,span_start_i)'''
assert s.count(old)==1;s=s.replace(old,new)
old2='  start:usize = select(negative,one,ai)';new2='  after_sign:usize = int.add.wrap(ai,one)\n  start_index:usize = select(negative,after_sign,ai)'
assert s.count(old2)==1;s=s.replace(old2,new2).replace('compare.lt(start,an)','compare.lt(start_index,an)').replace('first_digit(a,an,start,negative)','first_digit(a,an,start_index,negative)')
s=s.replace('hia-asm.v1 hepta.hia.program.v9 json_number_kind\n','hia-asm.v1 hepta.hia.program.v9 json_number_kind_span\n')
OUT.write_text(s)
