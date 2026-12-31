hia-asm.v1 hepta.hia.program.v9 selfhost_exec
fn f0(v0:readbuf,v1:mutbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:mutbuf)
  v3:u32 = call(v0,v1,v2) {"function":"f14"}
  v4:u64 = int.cast(v3) {"mode":"wrap"}
  v5:u64 = const() {"value":4096}
  v6:bool = compare.le(v4,v5)
  branch v6 b2(v0,v1) b1(v3)
block b1(v7:u32)
  ret(v7)
block b2(v8:readbuf,v9:mutbuf)
  v10:u64 = const() {"value":40}
  v11:usize = int.cast(v10) {"mode":"wrap"}
  v12:u64 = buffer.load.u64.le(v9,v11)
  v13:u64 = const() {"value":96}
  v14:u64 = int.add.wrap(v12,v13)
  v15:usize = int.cast(v14) {"mode":"wrap"}
  v16:u64 = buffer.load.u64.le(v9,v15)
  v17:u64 = const() {"value":320}
  v18:u64 = int.add.wrap(v16,v17)
  jump b3(v8,v9,v18,v16)
block b3(v19:readbuf,v20:mutbuf,v21:u64,v22:u64)
  v23:u64 = const() {"value":1}
  v24:u64 = int.sub.wrap(v22,v23)
  v25:u64 = const() {"value":64}
  v26:u64 = int.add.wrap(v24,v25)
  v27:usize = int.cast(v26) {"mode":"wrap"}
  v28:u8 = buffer.load(v20,v27)
  v29:u64 = const() {"value":320}
  v30:u64 = int.add.wrap(v24,v29)
  v31:usize = int.cast(v30) {"mode":"wrap"}
  _ = buffer.store(v20,v31,v28)
  v32:u64 = const() {"value":0}
  v33:bool = compare.eq(v24,v32)
  branch v33 b4(v19,v20,v21) b3(v19,v20,v21,v24)
block b4(v34:readbuf,v35:mutbuf,v36:u64)
  v37:u64 = const() {"value":0}
  v38:usize = int.cast(v37) {"mode":"wrap"}
  v39:u8 = int.cast(v37) {"mode":"wrap"}
  v40:u64 = const() {"value":320}
  v41:usize = int.cast(v40) {"mode":"wrap"}
  _ = buffer.fill_range(v35,v38,v41,v39)
  v42:u64 = const() {"value":4096}
  v43:u64 = int.sub.wrap(v42,v36)
  v44:usize = int.cast(v36) {"mode":"wrap"}
  v45:usize = int.cast(v43) {"mode":"wrap"}
  _ = buffer.fill_range(v35,v44,v45,v39)
  v46:u64 = call(v34) {"function":"f1"}
  v47:u64 = const() {"value":12}
  v48:u64 = int.sub.wrap(v46,v47)
  v49:u64 = const() {"value":1}
  v50:u64 = const() {"value":13}
  v51:u32 = call(v35,v34,v37,v48,v36,v49,v50) {"function":"f15"}
  ret(v51)
end
