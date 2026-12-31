hia-asm.v1 hepta.hia.program.v9 selfhost_exec
fn f0(v0:readbuf,v1:mutbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:mutbuf)
  v21:usize = buffer.len(v0)
  v22:u64 = int.cast(v21) {"mode":"wrap"}
  v23:u64 = const() {"value":20}
  v24:bool = compare.ge(v22,v23)
  v25:u64 = const() {"value":2048}
  v26:bool = compare.le(v22,v25)
  v27:usize = buffer.len(v1)
  v28:u64 = int.cast(v27) {"mode":"wrap"}
  v29:u64 = const() {"value":4096}
  v30:bool = compare.ge(v28,v29)
  v31:bool = bool.and(v24,v26)
  v32:bool = bool.and(v31,v30)
  branch v32 b2(v0,v1) b1()
block b1()
  v33:u64 = const() {"value":4294967295}
  v34:u32 = int.cast(v33) {"mode":"wrap"}
  ret(v34)
block b2(v3:readbuf,v4:mutbuf)
  v35:u64 = call(v3) {"function":"f1"}
  v36:u64 = const() {"value":0}
  v37:bool = compare.ne(v35,v36)
  v38:u64 = const() {"value":0}
  branch v37 b3(v3,v4,v35,v38) b1()
block b3(v5:readbuf,v6:mutbuf,v7:u64,v8:u64)
  v39:usize = int.cast(v8) {"mode":"wrap"}
  v40:u64 = const() {"value":0}
  _ = buffer.store.u64.le(v6,v39,v40)
  v41:u64 = const() {"value":8}
  v42:u64 = int.add.wrap(v8,v41)
  v43:u64 = const() {"value":2048}
  v44:bool = compare.lt(v42,v43)
  branch v44 b3(v5,v6,v7,v42) b4(v5,v6,v7)
block b4(v9:readbuf,v10:mutbuf,v11:u64)
  v45:u64 = const() {"value":72}
  v46:u64 = const() {"value":1}
  v47:u64 = call(v9,v10,v11,v45,v46) {"function":"f5"}
  v48:u64 = const() {"value":0}
  v49:bool = compare.ne(v47,v48)
  branch v49 b5(v9,v10,v11,v47) b1()
block b5(v12:readbuf,v13:mutbuf,v14:u64,v15:u64)
  v50:u64 = const() {"value":76}
  v51:u64 = int.sub.wrap(v15,v50)
  v52:u64 = const() {"value":2}
  v53:u64 = int.shr.checked(v51,v52)
  v54:u64 = const() {"value":5}
  v55:u64 = int.add.wrap(v53,v54)
  v56:u64 = const() {"value":524287}
  v57:u64 = bit.and(v55,v56)
  v58:u64 = const() {"value":5}
  v59:u64 = int.shl.checked(v57,v58)
  v60:u64 = const() {"value":1409286147}
  v61:u64 = int.add.wrap(v60,v59)
  v62:u64 = const() {"value":32}
  v63:u64 = int.shl.checked(v61,v62)
  v64:u64 = const() {"value":4043313407}
  v65:u64 = bit.or(v64,v63)
  v66:u64 = const() {"value":64}
  v67:usize = int.cast(v66) {"mode":"wrap"}
  _ = buffer.store.u64.le(v13,v67,v65)
  v68:u64 = const() {"value":4043313407}
  v69:u64 = const() {"value":32}
  v70:u64 = int.shl.checked(v68,v69)
  v71:u64 = const() {"value":3506442471}
  v72:u64 = bit.or(v71,v70)
  v73:usize = int.cast(v15) {"mode":"wrap"}
  _ = buffer.store.u64.le(v13,v73,v72)
  v74:u64 = const() {"value":8}
  v75:u64 = int.add.wrap(v15,v74)
  v76:u64 = const() {"value":0}
  v77:u64 = int.sub.wrap(v76,v53)
  v78:u64 = const() {"value":3}
  v79:u64 = int.sub.wrap(v77,v78)
  v80:u64 = const() {"value":524287}
  v81:u64 = bit.and(v79,v80)
  v82:u64 = const() {"value":5}
  v83:u64 = int.shl.checked(v81,v82)
  v84:u64 = const() {"value":1409286146}
  v85:u64 = int.add.wrap(v84,v83)
  v86:u64 = const() {"value":4}
  v87:u64 = int.add.wrap(v53,v86)
  v88:u64 = const() {"value":524287}
  v89:u64 = bit.and(v87,v88)
  v90:u64 = const() {"value":5}
  v91:u64 = int.shl.checked(v89,v90)
  v92:u64 = const() {"value":3019898887}
  v93:u64 = int.add.wrap(v92,v91)
  v94:u64 = const() {"value":32}
  v95:u64 = int.shl.checked(v93,v94)
  v96:u64 = bit.or(v85,v95)
  v97:usize = int.cast(v75) {"mode":"wrap"}
  _ = buffer.store.u64.le(v13,v97,v96)
  v98:u64 = const() {"value":16}
  v99:u64 = int.add.wrap(v15,v98)
  v100:u64 = const() {"value":0}
  v101:u64 = call(v12,v13,v14,v99,v100) {"function":"f5"}
  v102:u64 = const() {"value":2}
  v103:u64 = int.mul.wrap(v15,v102)
  v104:u64 = const() {"value":56}
  v105:u64 = int.sub.wrap(v103,v104)
  v106:bool = compare.eq(v101,v105)
  branch v106 b6(v12,v13,v14,v53,v101) b1()
block b6(v16:readbuf,v17:mutbuf,v18:u64,v19:u64,v20:u64)
  v107:u64 = const() {"value":0}
  v108:u64 = int.sub.wrap(v107,v19)
  v109:u64 = const() {"value":2}
  v110:u64 = int.sub.wrap(v108,v109)
  v111:u64 = const() {"value":524287}
  v112:u64 = bit.and(v110,v111)
  v113:u64 = const() {"value":5}
  v114:u64 = int.shl.checked(v112,v113)
  v115:u64 = const() {"value":1409286145}
  v116:u64 = int.add.wrap(v115,v114)
  v117:u64 = const() {"value":32}
  v118:u64 = int.shl.checked(v116,v117)
  v119:u64 = const() {"value":4043310311}
  v120:u64 = bit.or(v119,v118)
  v121:usize = int.cast(v20) {"mode":"wrap"}
  _ = buffer.store.u64.le(v17,v121,v120)
  v122:u64 = const() {"value":8}
  v123:u64 = int.add.wrap(v20,v122)
  v124:usize = int.cast(v123) {"mode":"wrap"}
  v125:u64 = const() {"value":3596551104}
  _ = buffer.store.u64.le(v17,v124,v125)
  v126:u64 = const() {"value":12}
  v127:u64 = int.sub.wrap(v18,v126)
  v128:u64 = const() {"value":12}
  v129:u64 = int.add.wrap(v20,v128)
  v130:u64 = const() {"value":0}
  v131:u32 = call(v16,v17,v130,v127,v129) {"function":"f7"}
  ret(v131)
end
fn f1(v0:readbuf) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:readbuf)
  v6:u64 = const() {"value":9}
  v7:usize = int.cast(v6) {"mode":"wrap"}
  v8:u8 = buffer.load(v0,v7)
  v9:u64 = int.cast(v8) {"mode":"wrap"}
  v10:u64 = const() {"value":0}
  v11:usize = int.cast(v10) {"mode":"wrap"}
  v12:u64 = buffer.load.u64.le(v0,v11)
  v13:u64 = const() {"value":3544406871819503944}
  v14:bool = compare.eq(v12,v13)
  v15:u64 = const() {"value":8}
  v16:usize = int.cast(v15) {"mode":"wrap"}
  v17:u8 = buffer.load(v0,v16)
  v18:u64 = int.cast(v17) {"mode":"wrap"}
  v19:u64 = const() {"value":32}
  v20:bool = compare.eq(v18,v19)
  v21:u64 = const() {"value":10}
  v22:usize = int.cast(v21) {"mode":"wrap"}
  v23:u8 = buffer.load(v0,v22)
  v24:u64 = int.cast(v23) {"mode":"wrap"}
  v25:u64 = const() {"value":32}
  v26:bool = compare.eq(v24,v25)
  v27:u64 = const() {"value":49}
  v28:bool = compare.ge(v9,v27)
  v29:u64 = const() {"value":54}
  v30:bool = compare.le(v9,v29)
  v31:bool = bool.and(v14,v20)
  v32:bool = bool.and(v31,v26)
  v33:bool = bool.and(v32,v28)
  v34:bool = bool.and(v33,v30)
  v35:u64 = const() {"value":11}
  branch v34 b2(v0,v35) b1()
block b1()
  v36:u64 = const() {"value":0}
  ret(v36)
block b2(v1:readbuf,v2:u64)
  v37:usize = buffer.len(v1)
  v38:u64 = int.cast(v37) {"mode":"wrap"}
  v39:bool = compare.lt(v2,v38)
  v40:u64 = const() {"value":74}
  v41:bool = compare.le(v2,v40)
  v42:bool = bool.and(v39,v41)
  branch v42 b3(v1,v2) b1()
block b3(v3:readbuf,v4:u64)
  v43:usize = int.cast(v4) {"mode":"wrap"}
  v44:u8 = buffer.load(v3,v43)
  v45:u64 = int.cast(v44) {"mode":"wrap"}
  v46:u64 = const() {"value":65}
  v47:bool = compare.ge(v45,v46)
  v48:u64 = const() {"value":90}
  v49:bool = compare.le(v45,v48)
  v50:bool = bool.and(v47,v49)
  v51:u64 = const() {"value":97}
  v52:bool = compare.ge(v45,v51)
  v53:u64 = const() {"value":122}
  v54:bool = compare.le(v45,v53)
  v55:bool = bool.and(v52,v54)
  v56:u64 = const() {"value":11}
  v57:bool = compare.gt(v4,v56)
  v58:u64 = const() {"value":95}
  v59:bool = compare.eq(v45,v58)
  v60:u64 = const() {"value":48}
  v61:bool = compare.ge(v45,v60)
  v62:u64 = const() {"value":57}
  v63:bool = compare.le(v45,v62)
  v64:bool = bool.and(v61,v63)
  v65:bool = bool.or(v59,v64)
  v66:bool = bool.and(v57,v65)
  v67:bool = bool.or(v50,v55)
  v68:bool = bool.or(v67,v66)
  v69:u64 = const() {"value":1}
  v70:u64 = int.add.wrap(v4,v69)
  v71:u64 = const() {"value":10}
  v72:bool = compare.eq(v45,v71)
  v73:u64 = const() {"value":11}
  v74:bool = compare.gt(v4,v73)
  v75:bool = bool.and(v72,v74)
  v76:u64 = const() {"value":1}
  v77:u64 = int.add.wrap(v4,v76)
  v78:u64 = const() {"value":0}
  v79:u64 = select(v75,v77,v78)
  branch v68 b2(v3,v70) b4(v79)
block b4(v5:u64)
  ret(v5)
end
fn f2(v0:readbuf,v1:u64,v2:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:u64,v2:u64)
  v12:u64 = const() {"value":3}
  v13:u64 = int.add.wrap(v1,v12)
  v14:usize = buffer.len(v0)
  v15:u64 = int.cast(v14) {"mode":"wrap"}
  v16:bool = compare.le(v13,v15)
  branch v16 b2(v0,v1,v2) b1()
block b1()
  v17:u64 = const() {"value":0}
  ret(v17)
block b2(v3:readbuf,v4:u64,v5:u64)
  v18:u64 = const() {"value":1}
  v19:u64 = int.add.wrap(v4,v18)
  v20:usize = int.cast(v19) {"mode":"wrap"}
  v21:u8 = buffer.load(v3,v20)
  v22:u64 = int.cast(v21) {"mode":"wrap"}
  v23:u64 = const() {"value":48}
  v24:u64 = int.sub.wrap(v22,v23)
  v25:u64 = const() {"value":2}
  v26:u64 = int.add.wrap(v4,v25)
  v27:usize = int.cast(v26) {"mode":"wrap"}
  v28:u8 = buffer.load(v3,v27)
  v29:u64 = int.cast(v28) {"mode":"wrap"}
  v30:usize = int.cast(v4) {"mode":"wrap"}
  v31:u8 = buffer.load(v3,v30)
  v32:u64 = int.cast(v31) {"mode":"wrap"}
  v33:u64 = const() {"value":118}
  v34:bool = compare.eq(v32,v33)
  v35:u64 = const() {"value":9}
  v36:bool = compare.le(v24,v35)
  v37:bool = bool.and(v34,v36)
  v38:u64 = const() {"value":1}
  v39:bool = compare.ge(v24,v38)
  v40:u64 = const() {"value":3}
  v41:bool = compare.le(v24,v40)
  v42:u64 = const() {"value":4}
  v43:u64 = int.add.wrap(v4,v42)
  v44:usize = buffer.len(v3)
  v45:u64 = int.cast(v44) {"mode":"wrap"}
  v46:bool = compare.le(v43,v45)
  v47:u64 = const() {"value":48}
  v48:bool = compare.ge(v29,v47)
  v49:u64 = const() {"value":57}
  v50:bool = compare.le(v29,v49)
  v51:bool = bool.and(v37,v39)
  v52:bool = bool.and(v51,v41)
  v53:bool = bool.and(v52,v46)
  v54:bool = bool.and(v53,v48)
  v55:bool = bool.and(v54,v50)
  v56:u64 = const() {"value":10}
  v57:u64 = int.mul.wrap(v24,v56)
  v58:u64 = const() {"value":48}
  v59:u64 = int.sub.wrap(v29,v58)
  v60:u64 = int.add.wrap(v57,v59)
  v61:bool = compare.eq(v29,v5)
  v62:bool = bool.and(v37,v61)
  v63:u64 = const() {"value":3}
  v64:u64 = int.add.wrap(v4,v63)
  v65:u64 = const() {"value":0}
  v66:u64 = select(v62,v64,v65)
  branch v55 b3(v3,v4,v5,v60) b4(v66,v24)
block b3(v6:readbuf,v7:u64,v8:u64,v9:u64)
  v67:u64 = const() {"value":3}
  v68:u64 = int.add.wrap(v7,v67)
  v69:usize = int.cast(v68) {"mode":"wrap"}
  v70:u8 = buffer.load(v6,v69)
  v71:u64 = int.cast(v70) {"mode":"wrap"}
  v72:bool = compare.eq(v71,v8)
  v73:u64 = const() {"value":4}
  v74:u64 = int.add.wrap(v7,v73)
  v75:u64 = const() {"value":0}
  v76:u64 = select(v72,v74,v75)
  jump b4(v76,v9)
block b4(v10:u64,v11:u64)
  v77:u64 = const() {"value":0}
  v78:bool = compare.ne(v10,v77)
  v79:u64 = const() {"value":8}
  v80:bool = compare.lt(v11,v79)
  v81:u64 = const() {"value":16}
  v82:bool = compare.ge(v11,v81)
  v83:u64 = const() {"value":31}
  v84:bool = compare.le(v11,v83)
  v85:bool = bool.and(v82,v84)
  v86:bool = bool.or(v80,v85)
  v87:bool = bool.and(v78,v86)
  v88:u64 = const() {"value":8}
  v89:u64 = int.shl.checked(v10,v88)
  v90:u64 = bit.or(v89,v11)
  v91:u64 = const() {"value":0}
  v92:u64 = select(v87,v90,v91)
  ret(v92)
end
fn f3(v0:readbuf,v1:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:u64)
  v12:u64 = const() {"value":0}
  v13:u64 = const() {"value":0}
  jump b1(v0,v1,v12,v13)
block b1(v2:readbuf,v3:u64,v4:u64,v5:u64)
  v14:usize = buffer.len(v2)
  v15:u64 = int.cast(v14) {"mode":"wrap"}
  v16:bool = compare.lt(v3,v15)
  v17:u64 = const() {"value":7}
  v18:bool = compare.le(v5,v17)
  v19:bool = bool.and(v16,v18)
  branch v19 b2(v2,v3,v4,v5) b4()
block b2(v6:readbuf,v7:u64,v8:u64,v9:u64)
  v20:usize = int.cast(v7) {"mode":"wrap"}
  v21:u8 = buffer.load(v6,v20)
  v22:u64 = int.cast(v21) {"mode":"wrap"}
  v23:u64 = const() {"value":32}
  v24:bool = compare.gt(v22,v23)
  v25:u64 = const() {"value":127}
  v26:bool = compare.lt(v22,v25)
  v27:bool = bool.and(v24,v26)
  v28:u64 = const() {"value":1}
  v29:u64 = int.add.wrap(v7,v28)
  v30:u64 = const() {"value":8}
  v31:u64 = int.shl.checked(v8,v30)
  v32:u64 = bit.or(v31,v22)
  v33:u64 = const() {"value":1}
  v34:u64 = int.add.wrap(v9,v33)
  v35:u64 = const() {"value":32}
  v36:bool = compare.eq(v22,v35)
  v37:u64 = const() {"value":0}
  v38:u64 = select(v36,v8,v37)
  v39:u64 = const() {"value":1}
  v40:u64 = int.add.wrap(v7,v39)
  branch v27 b1(v6,v29,v32,v34) b3(v38,v40)
block b3(v10:u64,v11:u64)
  v41:u64 = call(v10) {"function":"f4"}
  v42:u64 = const() {"value":0}
  v43:bool = compare.ne(v41,v42)
  v44:u64 = const() {"value":40}
  v45:u64 = int.shl.checked(v11,v44)
  v46:u64 = bit.or(v45,v41)
  v47:u64 = const() {"value":0}
  v48:u64 = select(v43,v46,v47)
  ret(v48)
block b4()
  v49:u64 = const() {"value":0}
  ret(v49)
end
fn f4(v0:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:u64)
  v1:u64 = const() {"value":0}
  v2:u64 = const() {"value":6382692}
  v3:bool = compare.eq(v0,v2)
  v4:u64 = const() {"value":1319142400}
  v5:u64 = select(v3,v4,v1)
  v6:u64 = const() {"value":7566690}
  v7:bool = compare.eq(v0,v6)
  v8:u64 = const() {"value":1856013312}
  v9:u64 = select(v7,v8,v5)
  v10:u64 = const() {"value":7173484}
  v11:bool = compare.eq(v0,v10)
  v12:u64 = const() {"value":1319148544}
  v13:u64 = select(v11,v12,v9)
  v14:u64 = const() {"value":6647666}
  v15:bool = compare.eq(v0,v14)
  v16:u64 = const() {"value":1847598080}
  v17:u64 = select(v15,v16,v13)
  v18:u64 = const() {"value":6385252}
  v19:bool = compare.eq(v0,v18)
  v20:u64 = const() {"value":1310727168}
  v21:u64 = select(v19,v20,v17)
  v22:u64 = const() {"value":7303794}
  v23:bool = compare.eq(v0,v22)
  v24:u64 = const() {"value":1319115776}
  v25:u64 = select(v23,v24,v21)
  v26:u64 = const() {"value":6449507}
  v27:bool = compare.eq(v0,v26)
  v28:u64 = const() {"value":1314921472}
  v29:u64 = select(v27,v28,v25)
  v30:u64 = const() {"value":6452076}
  v31:bool = compare.eq(v0,v30)
  v32:u64 = const() {"value":10441726976}
  v33:u64 = select(v31,v32,v29)
  v34:u64 = const() {"value":1668114537}
  v35:bool = compare.eq(v0,v34)
  v36:u64 = const() {"value":1855992832}
  v37:u64 = select(v35,v36,v33)
  v38:u64 = const() {"value":1668114547}
  v39:bool = compare.eq(v0,v38)
  v40:u64 = const() {"value":1855994880}
  v41:u64 = select(v39,v40,v37)
  v42:u64 = const() {"value":1668113777}
  v43:bool = compare.eq(v0,v42)
  v44:u64 = const() {"value":1856015360}
  v45:u64 = select(v43,v44,v41)
  v46:u64 = const() {"value":126892328759606}
  v47:bool = compare.eq(v0,v46)
  v48:u64 = const() {"value":5623534592}
  v49:u64 = select(v47,v48,v45)
  v50:u64 = const() {"value":126892328760113}
  v51:bool = compare.eq(v0,v50)
  v52:u64 = const() {"value":5624517632}
  v53:u64 = select(v51,v52,v49)
  v54:u64 = const() {"value":32496514751148849}
  v55:bool = compare.eq(v0,v54)
  v56:u64 = const() {"value":5622531072}
  v57:u64 = select(v55,v56,v53)
  v58:u64 = const() {"value":7497076}
  v59:bool = compare.eq(v0,v58)
  v60:u64 = const() {"value":12884901888}
  v61:u64 = select(v59,v60,v57)
  ret(v61)
end
fn f5(v0:readbuf,v1:mutbuf,v2:u64,v3:u64,v4:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:u64,v3:u64,v4:u64)
  v47:u64 = const() {"value":9}
  v48:usize = int.cast(v47) {"mode":"wrap"}
  v49:u8 = buffer.load(v0,v48)
  v50:u64 = int.cast(v49) {"mode":"wrap"}
  v51:u64 = const() {"value":48}
  v52:u64 = int.sub.wrap(v50,v51)
  v53:u64 = const() {"value":0}
  jump b2(v0,v1,v2,v3,v4,v52,v53)
block b1()
  v54:u64 = const() {"value":0}
  ret(v54)
block b2(v5:readbuf,v6:mutbuf,v7:u64,v8:u64,v9:u64,v10:u64,v11:u64)
  v55:u64 = const() {"value":0}
  v56:bool = compare.ne(v9,v55)
  v57:u64 = const() {"value":1019282432}
  v58:u64 = const() {"value":3158328320}
  v59:u64 = select(v56,v57,v58)
  v60:u64 = const() {"value":33}
  v61:u64 = int.mul.wrap(v11,v60)
  v62:u64 = int.add.wrap(v59,v61)
  v63:usize = int.cast(v8) {"mode":"wrap"}
  _ = buffer.store.u64.le(v6,v63,v62)
  v64:u64 = const() {"value":1}
  v65:u64 = int.add.wrap(v11,v64)
  v66:u64 = const() {"value":4}
  v67:u64 = int.add.wrap(v8,v66)
  v68:bool = compare.lt(v65,v10)
  v69:u64 = const() {"value":1}
  v70:u64 = int.shl.checked(v69,v10)
  v71:u64 = const() {"value":1}
  v72:u64 = int.sub.wrap(v70,v71)
  v73:u64 = const() {"value":0}
  branch v68 b2(v5,v6,v7,v67,v9,v10,v65) b3(v5,v6,v7,v67,v9,v72,v73)
block b3(v12:readbuf,v13:mutbuf,v14:u64,v15:u64,v16:u64,v17:u64,v18:u64)
  v74:u64 = call(v12,v14) {"function":"f3"}
  v75:u64 = const() {"value":0}
  v76:bool = compare.ne(v74,v75)
  v77:u64 = const() {"value":40}
  v78:u64 = int.shr.checked(v74,v77)
  v79:u64 = const() {"value":1099511627775}
  v80:u64 = bit.and(v74,v79)
  branch v76 b4(v12,v13,v78,v15,v16,v17,v18,v80) b1()
block b4(v19:readbuf,v20:mutbuf,v21:u64,v22:u64,v23:u64,v24:u64,v25:u64,v26:u64)
  v81:u64 = const() {"value":32}
  v82:u64 = int.shr.checked(v26,v81)
  v83:u64 = const() {"value":3}
  v84:bool = compare.eq(v82,v83)
  v85:u64 = const() {"value":40}
  v86:u64 = int.shl.checked(v23,v85)
  v87:u64 = bit.or(v26,v86)
  branch v84 b5(v19,v20,v21,v22,v23,v24) b6(v19,v20,v21,v22,v24,v25,v87)
block b5(v27:readbuf,v28:mutbuf,v29:u64,v30:u64,v31:u64,v32:u64)
  v88:u64 = const() {"value":10}
  v89:u64 = call(v27,v29,v88) {"function":"f2"}
  v90:u64 = const() {"value":255}
  v91:u64 = bit.and(v89,v90)
  v92:u64 = const() {"value":0}
  v93:bool = compare.ne(v31,v92)
  v94:u64 = const() {"value":1015088320}
  v95:u64 = const() {"value":3154134208}
  v96:u64 = select(v93,v94,v95)
  v97:u64 = int.add.wrap(v96,v91)
  v98:usize = int.cast(v30) {"mode":"wrap"}
  _ = buffer.store.u64.le(v28,v98,v97)
  v99:u64 = const() {"value":8}
  v100:u64 = int.shr.checked(v89,v99)
  v101:usize = buffer.len(v27)
  v102:u64 = int.cast(v101) {"mode":"wrap"}
  v103:bool = compare.eq(v100,v102)
  v104:u64 = const() {"value":1}
  v105:u64 = int.shl.checked(v104,v91)
  v106:u64 = bit.and(v32,v105)
  v107:u64 = const() {"value":0}
  v108:bool = compare.ne(v106,v107)
  v109:bool = bool.and(v103,v108)
  v110:u64 = const() {"value":4}
  v111:u64 = int.add.wrap(v30,v110)
  v112:u64 = const() {"value":0}
  v113:u64 = select(v109,v111,v112)
  ret(v113)
block b6(v33:readbuf,v34:mutbuf,v35:u64,v36:u64,v37:u64,v38:u64,v39:u64)
  v114:u64 = const() {"value":1099511627775}
  v115:u64 = bit.and(v39,v114)
  v116:u64 = call(v33,v35,v115,v37) {"function":"f6"}
  v117:u64 = const() {"value":0}
  v118:bool = compare.ne(v116,v117)
  v119:u64 = const() {"value":64}
  v120:bool = compare.lt(v38,v119)
  v121:bool = bool.and(v118,v120)
  v122:u64 = const() {"value":40}
  v123:u64 = int.shr.checked(v39,v122)
  branch v121 b7(v33,v34,v116,v36,v123,v37,v38) b1()
block b7(v40:readbuf,v41:mutbuf,v42:u64,v43:u64,v44:u64,v45:u64,v46:u64)
  v124:u64 = const() {"value":4294967295}
  v125:u64 = bit.and(v42,v124)
  v126:usize = int.cast(v43) {"mode":"wrap"}
  _ = buffer.store.u64.le(v41,v126,v125)
  v127:u64 = const() {"value":32}
  v128:u64 = int.shr.checked(v42,v127)
  v129:u64 = const() {"value":4}
  v130:u64 = int.add.wrap(v43,v129)
  v131:u64 = const() {"value":31}
  v132:u64 = bit.and(v42,v131)
  v133:u64 = const() {"value":1}
  v134:u64 = int.shl.checked(v133,v132)
  v135:u64 = bit.or(v45,v134)
  v136:u64 = const() {"value":1}
  v137:u64 = int.add.wrap(v46,v136)
  jump b3(v40,v41,v128,v130,v44,v135,v137)
end
fn f6(v0:readbuf,v1:u64,v2:u64,v3:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:u64,v2:u64,v3:u64)
  v15:u64 = const() {"value":32}
  v16:u64 = int.shr.checked(v2,v15)
  v17:u64 = const() {"value":32}
  v18:u64 = call(v0,v1,v17) {"function":"f2"}
  v19:u64 = const() {"value":255}
  v20:u64 = bit.and(v18,v19)
  v21:u64 = const() {"value":0}
  v22:bool = compare.ne(v18,v21)
  v23:u64 = const() {"value":2}
  v24:bool = compare.ne(v16,v23)
  v25:u64 = const() {"value":255}
  v26:u64 = bit.and(v18,v25)
  v27:u64 = const() {"value":1}
  v28:u64 = int.shl.checked(v27,v26)
  v29:u64 = bit.and(v3,v28)
  v30:u64 = const() {"value":0}
  v31:bool = compare.ne(v29,v30)
  v32:bool = bool.or(v24,v31)
  v33:bool = bool.and(v22,v32)
  v34:u64 = const() {"value":8}
  v35:u64 = int.shr.checked(v18,v34)
  v36:u64 = const() {"value":4294967295}
  v37:u64 = bit.and(v2,v36)
  v38:u64 = int.add.wrap(v37,v20)
  branch v33 b2(v0,v35,v38,v16,v3) b1()
block b1()
  v39:u64 = const() {"value":0}
  ret(v39)
block b2(v4:readbuf,v5:u64,v6:u64,v7:u64,v8:u64)
  v40:u64 = const() {"value":1}
  v41:bool = compare.eq(v7,v40)
  v42:u64 = const() {"value":10}
  v43:u64 = const() {"value":32}
  v44:u64 = select(v41,v42,v43)
  v45:u64 = call(v4,v5,v44) {"function":"f2"}
  v46:u64 = const() {"value":0}
  v47:bool = compare.ne(v45,v46)
  v48:u64 = const() {"value":255}
  v49:u64 = bit.and(v45,v48)
  v50:u64 = const() {"value":1}
  v51:u64 = int.shl.checked(v50,v49)
  v52:u64 = bit.and(v8,v51)
  v53:u64 = const() {"value":0}
  v54:bool = compare.ne(v52,v53)
  v55:bool = bool.and(v47,v54)
  v56:u64 = const() {"value":255}
  v57:u64 = bit.and(v45,v56)
  v58:u64 = const() {"value":5}
  v59:u64 = int.shl.checked(v57,v58)
  v60:u64 = int.add.wrap(v6,v59)
  v61:u64 = const() {"value":1}
  v62:bool = compare.eq(v7,v61)
  v63:u64 = const() {"value":0}
  v64:u64 = select(v55,v60,v63)
  v65:u64 = const() {"value":8}
  v66:u64 = int.shr.checked(v45,v65)
  v67:u64 = const() {"value":0}
  v68:u64 = select(v55,v66,v67)
  branch v62 b3(v64,v45) b4(v4,v68,v60,v8)
block b3(v9:u64,v10:u64)
  v69:u64 = const() {"value":0}
  v70:bool = compare.ne(v9,v69)
  v71:u64 = const() {"value":8}
  v72:u64 = int.shr.checked(v10,v71)
  v73:u64 = const() {"value":32}
  v74:u64 = int.shl.checked(v72,v73)
  v75:u64 = bit.or(v9,v74)
  v76:u64 = const() {"value":0}
  v77:u64 = select(v70,v75,v76)
  ret(v77)
block b4(v11:readbuf,v12:u64,v13:u64,v14:u64)
  v78:u64 = const() {"value":10}
  v79:u64 = call(v11,v12,v78) {"function":"f2"}
  v80:u64 = const() {"value":0}
  v81:bool = compare.ne(v12,v80)
  v82:u64 = const() {"value":0}
  v83:bool = compare.ne(v79,v82)
  v84:u64 = const() {"value":255}
  v85:u64 = bit.and(v79,v84)
  v86:u64 = const() {"value":1}
  v87:u64 = int.shl.checked(v86,v85)
  v88:u64 = bit.and(v14,v87)
  v89:u64 = const() {"value":0}
  v90:bool = compare.ne(v88,v89)
  v91:bool = bool.and(v81,v83)
  v92:bool = bool.and(v91,v90)
  v93:u64 = const() {"value":255}
  v94:u64 = bit.and(v79,v93)
  v95:u64 = const() {"value":16}
  v96:u64 = int.shl.checked(v94,v95)
  v97:u64 = int.add.wrap(v13,v96)
  v98:u64 = const() {"value":8}
  v99:u64 = int.shr.checked(v79,v98)
  v100:u64 = const() {"value":32}
  v101:u64 = int.shl.checked(v99,v100)
  v102:u64 = bit.or(v97,v101)
  v103:u64 = const() {"value":0}
  v104:u64 = select(v92,v102,v103)
  ret(v104)
end
fn f7(v0:readbuf,v1:mutbuf,v2:u64,v3:u64,v4:u64) -> (u32) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:u64,v3:u64,v4:u64)
  v5:u64 = const() {"value":7}
  v6:u64 = int.add.wrap(v4,v5)
  v7:u64 = const() {"value":18446744073709551608}
  v8:u64 = bit.and(v6,v7)
  v9:u64 = const() {"value":96}
  v10:u64 = int.add.wrap(v8,v9)
  v11:u64 = int.add.wrap(v10,v3)
  v12:u64 = const() {"value":5}
  v13:u64 = int.add.wrap(v11,v12)
  v14:u64 = call(v1,v13) {"function":"f9"}
  v15:u64 = const() {"value":49}
  v16:u64 = int.add.wrap(v13,v15)
  v17:u64 = int.add.wrap(v16,v5)
  v18:u64 = bit.and(v17,v7)
  v19:u64 = const() {"value":0}
  v20:u64 = const() {"value":282584257676671}
  v21:usize = int.cast(v19) {"mode":"wrap"}
  _ = buffer.store.u64.le(v1,v21,v20)
  v22:u64 = const() {"value":16}
  v23:u64 = const() {"value":1}
  v24:u64 = const() {"value":183}
  v25:u64 = int.shl.checked(v24,v22)
  v26:u64 = bit.or(v23,v25)
  v27:u64 = const() {"value":32}
  v28:u64 = int.shl.checked(v23,v27)
  v29:u64 = bit.or(v26,v28)
  v30:usize = int.cast(v22) {"mode":"wrap"}
  _ = buffer.store.u64.le(v1,v30,v29)
  v31:u64 = const() {"value":40}
  v32:usize = int.cast(v31) {"mode":"wrap"}
  _ = buffer.store.u64.le(v1,v32,v18)
  v33:u64 = const() {"value":48}
  v34:u64 = const() {"value":64}
  v35:u64 = int.shl.checked(v34,v27)
  v36:usize = int.cast(v33) {"mode":"wrap"}
  _ = buffer.store.u64.le(v1,v36,v35)
  v37:u64 = const() {"value":56}
  v38:u64 = int.shl.checked(v34,v22)
  v39:u64 = const() {"value":6}
  v40:u64 = int.shl.checked(v39,v27)
  v41:u64 = bit.or(v38,v40)
  v42:u64 = const() {"value":4}
  v43:u64 = int.shl.checked(v42,v33)
  v44:u64 = bit.or(v41,v43)
  v45:usize = int.cast(v37) {"mode":"wrap"}
  _ = buffer.store.u64.le(v1,v45,v44)
  v46:u64 = const() {"value":24}
  v47:u64 = int.add.wrap(v8,v46)
  v48:u64 = const() {"value":3}
  v49:u64 = int.shl.checked(v48,v27)
  v50:u64 = int.shl.checked(v23,v33)
  v51:u64 = bit.or(v49,v50)
  v52:usize = int.cast(v47) {"mode":"wrap"}
  _ = buffer.store.u64.le(v1,v52,v51)
  v53:u64 = int.add.wrap(v8,v33)
  v54:u64 = int.shl.checked(v23,v33)
  v55:u64 = bit.or(v23,v54)
  v56:usize = int.cast(v53) {"mode":"wrap"}
  _ = buffer.store.u64.le(v1,v56,v55)
  v57:u64 = const() {"value":72}
  v58:u64 = int.add.wrap(v8,v57)
  v59:u64 = const() {"value":18}
  v60:u64 = int.shl.checked(v59,v27)
  v61:u64 = bit.or(v42,v60)
  v62:u64 = int.shl.checked(v23,v33)
  v63:u64 = bit.or(v61,v62)
  v64:usize = int.cast(v58) {"mode":"wrap"}
  _ = buffer.store.u64.le(v1,v64,v63)
  v65:u64 = const() {"value":88}
  v66:u64 = int.add.wrap(v8,v65)
  v67:u64 = int.sub.wrap(v4,v34)
  v68:usize = int.cast(v66) {"mode":"wrap"}
  _ = buffer.store.u64.le(v1,v68,v67)
  v69:u64 = int.add.wrap(v10,v23)
  v70:u64 = const() {"value":36}
  v71:usize = int.cast(v69) {"mode":"wrap"}
  v72:u8 = int.cast(v70) {"mode":"wrap"}
  _ = buffer.store(v1,v71,v72)
  v73:u64 = const() {"value":2}
  v74:u64 = int.add.wrap(v10,v73)
  v75:u64 = const() {"value":120}
  v76:usize = int.cast(v74) {"mode":"wrap"}
  v77:u8 = int.cast(v75) {"mode":"wrap"}
  _ = buffer.store(v1,v76,v77)
  jump b1(v0,v1,v2,v3,v4,v8,v10,v13,v18,v19)
block b1(v78:readbuf,v79:mutbuf,v80:u64,v81:u64,v82:u64,v83:u64,v84:u64,v85:u64,v86:u64,v87:u64)
  v88:bool = compare.lt(v87,v81)
  branch v88 b2(v78,v79,v80,v81,v82,v83,v84,v85,v86,v87) b3(v78,v79,v81,v82,v83,v84,v85,v86)
block b2(v89:readbuf,v90:mutbuf,v91:u64,v92:u64,v93:u64,v94:u64,v95:u64,v96:u64,v97:u64,v98:u64)
  v109:u64 = const() {"value":4}
  v110:u64 = int.add.wrap(v95,v109)
  v111:u64 = int.add.wrap(v110,v98)
  v112:u64 = const() {"value":11}
  v113:u64 = int.add.wrap(v91,v112)
  v114:u64 = int.add.wrap(v113,v98)
  v115:usize = int.cast(v114) {"mode":"wrap"}
  v116:u8 = buffer.load(v89,v115)
  v117:u64 = int.cast(v116) {"mode":"wrap"}
  v118:usize = int.cast(v111) {"mode":"wrap"}
  v119:u8 = int.cast(v117) {"mode":"wrap"}
  _ = buffer.store(v90,v118,v119)
  v120:u64 = const() {"value":1}
  v121:u64 = int.add.wrap(v98,v120)
  jump b1(v89,v90,v91,v92,v93,v94,v95,v96,v97,v121)
block b3(v99:readbuf,v100:mutbuf,v102:u64,v103:u64,v104:u64,v105:u64,v106:u64,v107:u64)
  v122:u64 = const() {"value":1}
  v123:u64 = const() {"value":6}
  v124:u64 = const() {"value":64}
  v125:u64 = int.sub.wrap(v103,v124)
  v126:u64 = const() {"value":0}
  v127:u64 = const() {"value":16}
  v128:u64 = call(v100,v107,v122,v122,v122,v123,v124,v125,v126,v127,v126) {"function":"f8"}
  v129:u64 = const() {"value":2}
  v130:u64 = const() {"value":7}
  v131:u64 = const() {"value":96}
  v132:u64 = const() {"value":3}
  v133:u64 = const() {"value":32}
  v134:u64 = int.shl.checked(v132,v133)
  v135:u64 = bit.or(v132,v134)
  v136:u64 = const() {"value":8}
  v137:u64 = const() {"value":24}
  v138:u64 = call(v100,v107,v129,v130,v129,v126,v104,v131,v135,v136,v137) {"function":"f8"}
  v139:u64 = const() {"value":15}
  v140:u64 = const() {"value":5}
  v141:u64 = int.add.wrap(v102,v140)
  v142:u64 = call(v100,v107,v132,v139,v132,v126,v105,v141,v126,v122,v126) {"function":"f8"}
  v143:u64 = const() {"value":4}
  v144:u64 = const() {"value":23}
  v145:u64 = const() {"value":49}
  v146:u64 = call(v100,v107,v143,v144,v132,v126,v106,v145,v126,v122,v126) {"function":"f8"}
  v147:u64 = const() {"value":33}
  v148:u64 = int.add.wrap(v106,v145)
  v149:u64 = call(v100,v107,v140,v147,v122,v126,v148,v126,v126,v122,v126) {"function":"f8"}
  v150:u64 = const() {"value":384}
  v151:u64 = int.add.wrap(v107,v150)
  v152:u32 = int.cast(v151) {"mode":"wrap"}
  ret(v152)
end
fn f8(v0:mutbuf,v1:u64,v2:u64,v3:u64,v4:u64,v5:u64,v6:u64,v7:u64,v8:u64,v9:u64,v10:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64,v2:u64,v3:u64,v4:u64,v5:u64,v6:u64,v7:u64,v8:u64,v9:u64,v10:u64)
  v11:u64 = const() {"value":64}
  v12:u64 = int.mul.wrap(v2,v11)
  v13:u64 = int.add.wrap(v1,v12)
  v14:u64 = const() {"value":32}
  v15:u64 = int.shl.checked(v4,v14)
  v16:u64 = bit.or(v3,v15)
  v17:usize = int.cast(v13) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v17,v16)
  v18:u64 = const() {"value":8}
  v19:u64 = int.add.wrap(v13,v18)
  v20:usize = int.cast(v19) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v20,v5)
  v21:u64 = const() {"value":24}
  v22:u64 = int.add.wrap(v13,v21)
  v23:usize = int.cast(v22) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v23,v6)
  v24:u64 = int.add.wrap(v13,v14)
  v25:usize = int.cast(v24) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v25,v7)
  v26:u64 = const() {"value":40}
  v27:u64 = int.add.wrap(v13,v26)
  v28:usize = int.cast(v27) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v28,v8)
  v29:u64 = const() {"value":48}
  v30:u64 = int.add.wrap(v13,v29)
  v31:usize = int.cast(v30) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v31,v9)
  v32:u64 = const() {"value":56}
  v33:u64 = int.add.wrap(v13,v32)
  v34:usize = int.cast(v33) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v34,v10)
  v35:u64 = const() {"value":0}
  ret(v35)
end
fn f9(v0:mutbuf,v1:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64)
  v2:u64 = const() {"value":0}
  v3:u64 = int.add.wrap(v1,v2)
  v4:u64 = const() {"value":3314777386191695360}
  v5:usize = int.cast(v3) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v5,v4)
  v6:u64 = const() {"value":8}
  v7:u64 = int.add.wrap(v1,v6)
  v8:u64 = const() {"value":3314757496449366387}
  v9:usize = int.cast(v7) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v9,v8)
  v10:u64 = const() {"value":16}
  v11:u64 = int.add.wrap(v1,v10)
  v12:u64 = const() {"value":3314757496449692787}
  v13:usize = int.cast(v11) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v13,v12)
  v14:u64 = const() {"value":24}
  v15:u64 = int.add.wrap(v1,v14)
  v16:u64 = const() {"value":7089075323386685555}
  v17:usize = int.cast(v15) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v17,v16)
  v18:u64 = const() {"value":32}
  v19:u64 = int.add.wrap(v1,v18)
  v20:u64 = const() {"value":5129148576381677056}
  v21:usize = int.cast(v19) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v21,v20)
  v22:u64 = const() {"value":40}
  v23:u64 = int.add.wrap(v1,v22)
  v24:u64 = const() {"value":7738135737529095502}
  v25:usize = int.cast(v23) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v25,v24)
  v26:u64 = const() {"value":48}
  v27:u64 = int.add.wrap(v1,v26)
  v28:usize = int.cast(v27) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v28,v2)
  ret(v2)
end
