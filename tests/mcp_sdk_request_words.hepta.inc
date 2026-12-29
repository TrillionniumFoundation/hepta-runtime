
fn f7(v0:mutbuf,v1:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64)
  v61:usize = buffer.len(v0)
  v62:u64 = int.cast(v61) {"mode":"wrap"}
  v63:u64 = const() {"value":8}
  v64:bool = compare.ge(v62,v63)
  v65:u64 = int.sub.wrap(v62,v63)
  v66:bool = compare.le(v1,v65)
  v67:bool = bool.and(v64,v66)
  branch v67 b1(v0,v1) b2(v0,v1)
block b1(v70:mutbuf,v71:u64)
  v73:usize = int.cast(v71) {"mode":"wrap"}
  v74:u64 = buffer.load.u64.le(v70,v73)
  ret(v74)
block b2(v87:mutbuf,v88:u64)
  v2:usize = int.cast(v88) {"mode":"wrap"}
  v3:u8 = buffer.load(v87,v2)
  v4:u64 = int.cast(v3) {"mode":"wrap"}
  v5:u64 = const() {"value":1}
  v6:u64 = int.add.wrap(v88,v5)
  v7:usize = int.cast(v6) {"mode":"wrap"}
  v8:u8 = buffer.load(v87,v7)
  v9:u64 = int.cast(v8) {"mode":"wrap"}
  v10:u64 = const() {"value":8}
  v11:u64 = int.shl.checked(v9,v10)
  v12:u64 = bit.or(v4,v11)
  v13:u64 = const() {"value":2}
  v14:u64 = int.add.wrap(v88,v13)
  v15:usize = int.cast(v14) {"mode":"wrap"}
  v16:u8 = buffer.load(v87,v15)
  v17:u64 = int.cast(v16) {"mode":"wrap"}
  v18:u64 = const() {"value":16}
  v19:u64 = int.shl.checked(v17,v18)
  v20:u64 = bit.or(v12,v19)
  v21:u64 = const() {"value":3}
  v22:u64 = int.add.wrap(v88,v21)
  v23:usize = int.cast(v22) {"mode":"wrap"}
  v24:u8 = buffer.load(v87,v23)
  v25:u64 = int.cast(v24) {"mode":"wrap"}
  v26:u64 = const() {"value":24}
  v27:u64 = int.shl.checked(v25,v26)
  v28:u64 = bit.or(v20,v27)
  v29:u64 = const() {"value":4}
  v30:u64 = int.add.wrap(v88,v29)
  v31:usize = int.cast(v30) {"mode":"wrap"}
  v32:u8 = buffer.load(v87,v31)
  v33:u64 = int.cast(v32) {"mode":"wrap"}
  v34:u64 = const() {"value":32}
  v35:u64 = int.shl.checked(v33,v34)
  v36:u64 = bit.or(v28,v35)
  v37:u64 = const() {"value":5}
  v38:u64 = int.add.wrap(v88,v37)
  v39:usize = int.cast(v38) {"mode":"wrap"}
  v40:u8 = buffer.load(v87,v39)
  v41:u64 = int.cast(v40) {"mode":"wrap"}
  v42:u64 = const() {"value":40}
  v43:u64 = int.shl.checked(v41,v42)
  v44:u64 = bit.or(v36,v43)
  v45:u64 = const() {"value":6}
  v46:u64 = int.add.wrap(v88,v45)
  v47:usize = int.cast(v46) {"mode":"wrap"}
  v48:u8 = buffer.load(v87,v47)
  v49:u64 = int.cast(v48) {"mode":"wrap"}
  v50:u64 = const() {"value":48}
  v51:u64 = int.shl.checked(v49,v50)
  v52:u64 = bit.or(v44,v51)
  v53:u64 = const() {"value":7}
  v54:u64 = int.add.wrap(v88,v53)
  v55:usize = int.cast(v54) {"mode":"wrap"}
  v56:u8 = buffer.load(v87,v55)
  v57:u64 = int.cast(v56) {"mode":"wrap"}
  v58:u64 = const() {"value":56}
  v59:u64 = int.shl.checked(v57,v58)
  v60:u64 = bit.or(v52,v59)
  ret(v60)
end
fn f8(v0:mutbuf,v1:u64,v2:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64,v2:u64)
  v61:usize = buffer.len(v0)
  v62:u64 = int.cast(v61) {"mode":"wrap"}
  v63:u64 = const() {"value":8}
  v64:bool = compare.ge(v62,v63)
  v65:u64 = int.sub.wrap(v62,v63)
  v66:bool = compare.le(v1,v65)
  v67:bool = bool.and(v64,v66)
  branch v67 b1(v0,v1,v2) b2(v0,v1,v2)
block b1(v70:mutbuf,v71:u64,v72:u64)
  v73:usize = int.cast(v71) {"mode":"wrap"}
  _ = buffer.store.u64.le(v70,v73,v72)
  ret(v72)
block b2(v87:mutbuf,v88:u64,v89:u64)
  v3:usize = int.cast(v88) {"mode":"wrap"}
  v4:u8 = int.cast(v89) {"mode":"wrap"}
  _ = buffer.store(v87,v3,v4)
  v5:u64 = const() {"value":1}
  v6:u64 = int.add.wrap(v88,v5)
  v7:u64 = const() {"value":8}
  v8:u64 = int.shr.checked(v89,v7)
  v9:usize = int.cast(v6) {"mode":"wrap"}
  v10:u8 = int.cast(v8) {"mode":"wrap"}
  _ = buffer.store(v87,v9,v10)
  v11:u64 = const() {"value":2}
  v12:u64 = int.add.wrap(v88,v11)
  v13:u64 = const() {"value":16}
  v14:u64 = int.shr.checked(v89,v13)
  v15:usize = int.cast(v12) {"mode":"wrap"}
  v16:u8 = int.cast(v14) {"mode":"wrap"}
  _ = buffer.store(v87,v15,v16)
  v17:u64 = const() {"value":3}
  v18:u64 = int.add.wrap(v88,v17)
  v19:u64 = const() {"value":24}
  v20:u64 = int.shr.checked(v89,v19)
  v21:usize = int.cast(v18) {"mode":"wrap"}
  v22:u8 = int.cast(v20) {"mode":"wrap"}
  _ = buffer.store(v87,v21,v22)
  v23:u64 = const() {"value":4}
  v24:u64 = int.add.wrap(v88,v23)
  v25:u64 = const() {"value":32}
  v26:u64 = int.shr.checked(v89,v25)
  v27:usize = int.cast(v24) {"mode":"wrap"}
  v28:u8 = int.cast(v26) {"mode":"wrap"}
  _ = buffer.store(v87,v27,v28)
  v29:u64 = const() {"value":5}
  v30:u64 = int.add.wrap(v88,v29)
  v31:u64 = const() {"value":40}
  v32:u64 = int.shr.checked(v89,v31)
  v33:usize = int.cast(v30) {"mode":"wrap"}
  v34:u8 = int.cast(v32) {"mode":"wrap"}
  _ = buffer.store(v87,v33,v34)
  v35:u64 = const() {"value":6}
  v36:u64 = int.add.wrap(v88,v35)
  v37:u64 = const() {"value":48}
  v38:u64 = int.shr.checked(v89,v37)
  v39:usize = int.cast(v36) {"mode":"wrap"}
  v40:u8 = int.cast(v38) {"mode":"wrap"}
  _ = buffer.store(v87,v39,v40)
  v41:u64 = const() {"value":7}
  v42:u64 = int.add.wrap(v88,v41)
  v43:u64 = const() {"value":56}
  v44:u64 = int.shr.checked(v89,v43)
  v45:usize = int.cast(v42) {"mode":"wrap"}
  v46:u8 = int.cast(v44) {"mode":"wrap"}
  _ = buffer.store(v87,v45,v46)
  ret(v89)
end
