hia-asm.v1 hepta.hia.program.v9 selfhost_exec
fn main(input:readbuf,output:mutbuf,work:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf,work:mutbuf)
  zero:usize = const() {"value":0}
  width:usize = const() {"value":8}
  size:usize = buffer.len(input)
  ready:bool = compare.ge(size,width)
  branch ready emit(input,output,zero) skip()
block emit(data:readbuf,dest:mutbuf,at:usize)
  word:u64 = buffer.load.u64.le(data,at)
  step:u64 = const() {"value":17}
  value:u64 = int.add.wrap(word,step)
  _ = buffer.store.u64.le(dest,at,value)
  count:u32 = const() {"value":8}
  ret(count)
block skip()
  none:u32 = const() {"value":0}
  ret(none)
end
