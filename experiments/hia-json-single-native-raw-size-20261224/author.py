"""Application composition using the existing borrowed-buffer contract only."""
from pathlib import Path
import re,sys
BOUND,DEC,OUT=map(Path,sys.argv[1:4]);s=BOUND.read_text();decoder=DEC.read_text()
s=s.replace('hia-asm.v1 hepta.hia.program.v9 json_full_arena_size_bound\n','hia-asm.v1 hepta.hia.program.v9 json_raw_full_size_application\n',1)
old='''fn json_full_arena_size_bound(arena:readbuf,wire:readbuf,out_entry:mutbuf,work_entry:mutbuf) -> (u32) effects(read,write,trap) entry(entry)
block entry(arena:readbuf,wire:readbuf,out_entry:mutbuf,work_entry:mutbuf)
  bytes:usize = buffer.len(arena)
  n:u64 = int.cast(bytes) {"mode":"wrap"}
  min:u64 = const() {"value":64}
  arena_enough:bool = compare.ge(n,min)'''
new='''fn private_size_used_arena(arena:readbuf,wire:readbuf,out_entry:mutbuf,work_entry:mutbuf,n:u64) -> (u32) effects(read,write,trap) entry(entry)
block entry(arena:readbuf,wire:readbuf,out_entry:mutbuf,work_entry:mutbuf,n:u64)
  bytes:usize = buffer.len(arena)
  capacity:u64 = int.cast(bytes) {"mode":"wrap"}
  min:u64 = const() {"value":64}
  minimum_ok:bool = compare.ge(n,min)
  capacity_ok:bool = compare.le(n,capacity)
  arena_enough:bool = bool.and(minimum_ok,capacity_ok)'''
assert s.count(old)==1;s=s.replace(old,new)
dec=decoder[decoder.index('fn f0('):]
dec=re.sub(r'\bfn (f\d+)\(',r'fn raw_decode_\1(',dec);dec=re.sub(r'"function":"(f\d+)"',r'"function":"raw_decode_\1"',dec)
entry='''fn json_raw_full_size(wire:readbuf,arena:mutbuf,decodework:mutbuf,numericout:mutbuf,numericwork:mutbuf) -> (u32) effects(read,write,trap) entry(entry)
block entry(wire:readbuf,arena:mutbuf,decodework:mutbuf,numericout:mutbuf,numericwork:mutbuf)
  work_len:usize = buffer.len(decodework)
  work_min:usize = const() {"value":1712}
  work_ok:bool = compare.ge(work_len,work_min)
  out_len:usize = buffer.len(numericout)
  out_min:usize = const() {"value":8}
  out_ok:bool = compare.ge(out_len,out_min)
  num_len:usize = buffer.len(numericwork)
  num_min:usize = const() {"value":4096}
  num_ok:bool = compare.ge(num_len,num_min)
  ok1:bool = bool.and(work_ok,out_ok)
  enough:bool = bool.and(ok1,num_ok)
  branch enough prepare(wire,arena,decodework,numericout,numericwork) invalid(wire,arena,decodework,numericout,numericwork)
block prepare(pw:readbuf,pa:mutbuf,pdw:mutbuf,pno:mutbuf,pnw:mutbuf)
  off48:usize = const() {"value":48}
  off56:usize = const() {"value":56}
  max_nodes:u64 = const() {"value":4096}
  max_depth:u64 = const() {"value":32}
  _ = buffer.store.u64.le(pdw,off48,max_nodes)
  _ = buffer.store.u64.le(pdw,off56,max_depth)
  status:u32 = call(pw,pa,pdw) {"function":"raw_decode_f0"}
  used:u64 = int.cast(status) {"mode":"wrap"}
  cap_size:usize = buffer.len(pa)
  cap:u64 = int.cast(cap_size) {"mode":"wrap"}
  min_arena:u64 = const() {"value":64}
  above:bool = compare.ge(used,min_arena)
  below:bool = compare.le(used,cap)
  good:bool = bool.and(above,below)
  branch good bound(pw,pa,pdw,pno,pnw,used) invalid(pw,pa,pdw,pno,pnw)
block bound(bw:readbuf,ba:mutbuf,bdw:mutbuf,bno:mutbuf,bnw:mutbuf,bu:u64)
  readonly:readbuf = borrow.read(ba)
  answer:u32 = call(readonly,bw,bno,bnw,bu) {"function":"private_size_used_arena"}
  _ = loan.end(readonly)
  ret(answer)
block invalid(xw:readbuf,xa:mutbuf,xdw:mutbuf,xno:mutbuf,xnw:mutbuf)
  bad:u32 = const() {"value":4294967295}
  ret(bad)
end
'''
OUT.write_text(s+dec+entry)
