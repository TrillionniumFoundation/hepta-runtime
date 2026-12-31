fn f4(v0:readbuf,v1:u64,v2:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:u64,v2:u64)
  v3:u64 = const() {"value":0}
  v4:usize = int.cast(v3) {"mode":"wrap"}
  v5:u64 = buffer.load.u64.le(v0,v4)
  v6:u64 = const() {"value":3544421221187799368}
  v7:bool = compare.eq(v5,v6)
  branch v7 b1() b2(v0,v1,v2)
block b1()
  v8:u64 = const() {"value":0}
  ret(v8)
block b2(v9:readbuf,v10:u64,v11:u64)
  v12:u64 = call(v9,v10,v11) {"function":"f2"}
  ret(v12)
end
