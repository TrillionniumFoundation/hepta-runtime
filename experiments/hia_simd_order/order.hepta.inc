fn f18(v0:readbuf,v1:mutbuf,v2:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:u64)
  v3:u64 = const() {"value":11}
  v4:usize = int.cast(v3) {"mode":"wrap"}
  v5:u8 = buffer.load(v0,v4)
  v6:u64 = int.cast(v5) {"mode":"wrap"}
  v7:u64 = const() {"value":118}
  v8:u64 = int.sub.wrap(v6,v7)
  jump b1(v1,v2,v8)
block b1(v9:mutbuf,v10:u64,v11:u64)
  v12:u64 = const() {"value":1}
  v13:u64 = int.sub.wrap(v10,v12)
  v14:usize = int.cast(v13) {"mode":"wrap"}
  v15:u8 = buffer.load(v9,v14)
  v16:u64 = const() {"value":128}
  v17:bool = compare.ge(v13,v16)
  v18:u64 = const() {"value":24}
  v19:u64 = const() {"value":12}
  v20:u64 = select(v17,v18,v19)
  v21:u64 = int.add.wrap(v13,v20)
  v22:usize = int.cast(v21) {"mode":"wrap"}
  _ = buffer.store(v9,v22,v15)
  v23:u64 = const() {"value":64}
  v24:bool = compare.lt(v23,v13)
  branch v24 b1(v9,v13,v11) b2(v9,v11)
block b2(v25:mutbuf,v26:u64)
  v27:u64 = const() {"value":1}
  v28:u64 = bit.and(v26,v27)
  v29:u64 = int.shr.checked(v26,v27)
  v30:u64 = const() {"value":140737488388096}
  v31:u64 = int.mul.wrap(v30,v28)
  v32:u64 = const() {"value":32768}
  v33:u64 = int.mul.wrap(v32,v29)
  v34:u64 = const() {"value":64}
  v35:usize = int.cast(v34) {"mode":"wrap"}
  v36:u64 = const() {"value":10448351279666167808}
  v37:u64 = int.add.wrap(v36,v31)
  _ = buffer.store.u64.le(v25,v35,v37)
  v38:u64 = const() {"value":72}
  v39:usize = int.cast(v38) {"mode":"wrap"}
  v40:u64 = buffer.load.u64.le(v25,v39)
  v41:u64 = const() {"value":18446744069414584320}
  v42:u64 = bit.and(v40,v41)
  v43:u64 = const() {"value":2432696518}
  v44:u64 = int.add.wrap(v43,v33)
  v45:u64 = bit.or(v42,v44)
  _ = buffer.store.u64.le(v25,v39,v45)
  v46:u64 = const() {"value":140}
  v47:usize = int.cast(v46) {"mode":"wrap"}
  v48:u64 = const() {"value":15060037299167297536}
  v49:u64 = int.add.wrap(v48,v31)
  _ = buffer.store.u64.le(v25,v47,v49)
  v50:u64 = const() {"value":148}
  v51:usize = int.cast(v50) {"mode":"wrap"}
  v52:u64 = buffer.load.u64.le(v25,v51)
  v53:u64 = bit.and(v52,v41)
  v54:u64 = const() {"value":3506438342}
  v55:u64 = int.add.wrap(v54,v33)
  v56:u64 = bit.or(v53,v55)
  _ = buffer.store.u64.le(v25,v51,v56)
  v57:u64 = const() {"value":4063232}
  v58:u64 = int.mul.wrap(v57,v28)
  v59:u64 = int.mul.wrap(v57,v29)
  v60:u64 = const() {"value":88}
  v61:usize = int.cast(v60) {"mode":"wrap"}
  v62:u64 = buffer.load.u64.le(v25,v61)
  v63:u64 = int.add.wrap(v62,v58)
  _ = buffer.store.u64.le(v25,v61,v63)
  v64:u64 = const() {"value":96}
  v65:usize = int.cast(v64) {"mode":"wrap"}
  v66:u64 = buffer.load.u64.le(v25,v65)
  v67:u64 = int.add.wrap(v66,v58)
  _ = buffer.store.u64.le(v25,v65,v67)
  v68:u64 = const() {"value":120}
  v69:usize = int.cast(v68) {"mode":"wrap"}
  v70:u64 = buffer.load.u64.le(v25,v69)
  v71:u64 = int.add.wrap(v70,v59)
  v72:u64 = bit.xor(v28,v29)
  v73:u64 = const() {"value":2050}
  v74:u64 = int.mul.wrap(v72,v73)
  v75:u64 = int.add.wrap(v71,v74)
  v76:u64 = const() {"value":32}
  v77:u64 = int.shl.checked(v74,v76)
  v78:u64 = int.sub.wrap(v75,v77)
  _ = buffer.store.u64.le(v25,v69,v78)
  v79:u64 = const() {"value":220}
  ret(v79)
end
