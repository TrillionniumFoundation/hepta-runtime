hia-asm.v2 hepta.hia.program.v9 selfhost_exec
fn main(input:readbuf,output:mutbuf,work:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(*)
  a:usize = buffer.len(input)
  b:usize = buffer.len(output)
  c:usize = buffer.len(work)
  x:u64 = int.cast(a) {"mode":"wrap"}
  y:u64 = int.cast(b) {"mode":"wrap"}
  z:u64 = int.cast(c) {"mode":"wrap"}
  i:usize = const 0
  j:usize = const 8
  k:usize = const 16
  _ = buffer.store.u64.le(output,i,x)
  _ = buffer.store.u64.le(output,j,y)
  _ = buffer.store.u64.le(output,k,z)
  count:u32 = const 24
  ret(count)
end
