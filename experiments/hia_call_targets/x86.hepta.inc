fn f4(v0:readbuf) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:readbuf)
  v1:u64 = const() {"value":0}
  v2:usize = int.cast(v1) {"mode":"wrap"}
  v3:u64 = buffer.load.u64.le(v0,v2)
  v4:u64 = const() {"value":8}
  v5:usize = int.cast(v4) {"mode":"wrap"}
  v6:u64 = buffer.load.u64.le(v0,v5)
  v7:u64 = const() {"value":8443462284519815288}
  v8:bool = compare.eq(v3,v7)
  v9:u64 = const() {"value":7795007989297867630}
  v10:bool = compare.eq(v6,v9)
  v11:u64 = const() {"value":16}
  v12:usize = int.cast(v11) {"mode":"wrap"}
  v13:u64 = buffer.load.u64.le(v0,v12)
  v14:u64 = const() {"value":8461814194867891817}
  v15:bool = compare.eq(v13,v14)
  v16:u64 = const() {"value":17}
  v17:usize = int.cast(v16) {"mode":"wrap"}
  v18:u64 = buffer.load.u64.le(v0,v17)
  v19:u64 = const() {"value":753629902077982062}
  v20:bool = compare.eq(v18,v19)
  v21:bool = bool.and(v8,v10)
  v22:bool = bool.and(v21,v15)
  v23:bool = bool.and(v22,v20)
  v24:u64 = const() {"value":8083174314330175608}
  v25:bool = compare.eq(v3,v24)
  v26:u64 = const() {"value":8606207838306905443}
  v27:bool = compare.eq(v6,v26)
  v28:u64 = const() {"value":15}
  v29:usize = int.cast(v28) {"mode":"wrap"}
  v30:u64 = buffer.load.u64.le(v0,v29)
  v31:u64 = const() {"value":748572201198646135}
  v32:bool = compare.eq(v30,v31)
  v33:bool = bool.and(v25,v27)
  v34:bool = bool.and(v33,v32)
  v35:u64 = const() {"value":1047}
  v36:u64 = const() {"value":0}
  v37:u64 = select(v34,v35,v36)
  v38:u64 = const() {"value":25}
  v39:u64 = select(v23,v38,v37)
  ret(v39)
end
fn f6(v0:readbuf,v1:mutbuf,v2:mutbuf,v3:u64,v4:u64,v5:u64,v6:u64,v7:u64) -> (u32) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:mutbuf,v3:u64,v4:u64,v5:u64,v6:u64,v7:u64)
  v8:u64 = call(v2,v1,v5,v4,v7) {"function":"f10"}
  v9:u64 = const() {"value":0}
  v10:bool = compare.eq(v8,v9)
  branch v10 b1(v0,v1,v2) b2(v0,v1,v2,v3,v4,v6,v8)
block b1(v11:readbuf,v12:mutbuf,v13:mutbuf)
  v14:u64 = const() {"value":4294967295}
  v15:u32 = int.cast(v14) {"mode":"wrap"}
  ret(v15)
block b2(v16:readbuf,v17:mutbuf,v18:mutbuf,v19:u64,v20:u64,v21:u64,v22:u64)
  v23:u64 = const() {"value":4}
  v24:bool = compare.eq(v20,v23)
  branch v24 b3(v16,v17,v18,v19,v21,v22) b4(v16,v17,v18,v19,v21,v22)
block b3(v25:readbuf,v26:mutbuf,v27:mutbuf,v28:u64,v29:u64,v30:u64)
  v31:u32 = call(v25,v26,v28,v29,v30) {"function":"f2"}
  ret(v31)
block b4(v32:readbuf,v33:mutbuf,v34:mutbuf,v35:u64,v36:u64,v37:u64)
  v38:u32 = call(v32,v33,v35,v36,v37) {"function":"f7"}
  ret(v38)
end
fn f10(v0:mutbuf,v1:mutbuf,v2:u64,v3:u64,v4:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:mutbuf,v2:u64,v3:u64,v4:u64)
  v5:u64 = const() {"value":4}
  v6:bool = compare.eq(v3,v5)
  v7:u64 = const() {"value":12228641}
  v8:u64 = const() {"value":9966183}
  v9:u64 = select(v6,v7,v8)
  v10:u64 = const() {"value":64}
  v11:bool = compare.lt(v10,v4)
  v12:u64 = const() {"value":448}
  v13:bool = compare.le(v4,v12)
  v14:bool = bool.and(v11,v13)
  branch v14 b1(v0,v1,v2,v9,v4,v10,v6) b9(v0,v1)
block b1(v15:mutbuf,v16:mutbuf,v17:u64,v18:u64,v19:u64,v20:u64,v21:bool)
  v22:u64 = const() {"value":4}
  v23:bool = compare.lt(v22,v17)
  v24:bool = bool.and(v21,v23)
  branch v24 b2(v15,v16,v17,v18,v19,v20) b4(v15,v16,v18,v19,v20,v20)
block b2(v25:mutbuf,v26:mutbuf,v27:u64,v28:u64,v29:u64,v30:u64)
  v31:usize = int.cast(v30) {"mode":"wrap"}
  v32:u64 = const() {"value":172408212292}
  _ = buffer.store.u64.le(v26,v31,v32)
  v33:u64 = const() {"value":6}
  v34:bool = compare.eq(v27,v33)
  v35:u64 = const() {"value":5}
  v36:u64 = int.add.wrap(v30,v35)
  branch v34 b3(v25,v26,v28,v29,v30) b4(v25,v26,v28,v29,v30,v36)
block b3(v37:mutbuf,v38:mutbuf,v39:u64,v40:u64,v41:u64)
  v42:u64 = const() {"value":5}
  v43:u64 = int.add.wrap(v41,v42)
  v44:usize = int.cast(v43) {"mode":"wrap"}
  v45:u64 = const() {"value":206768474948}
  _ = buffer.store.u64.le(v38,v44,v45)
  v46:u64 = const() {"value":10}
  v47:u64 = int.add.wrap(v41,v46)
  jump b4(v37,v38,v39,v40,v41,v47)
block b4(v48:mutbuf,v49:mutbuf,v50:u64,v51:u64,v52:u64,v53:u64)
  v54:usize = int.cast(v52) {"mode":"wrap"}
  v55:u64 = buffer.load.u64.le(v48,v54)
  v56:u64 = const() {"value":4294967295}
  v57:u64 = bit.and(v55,v56)
  v58:u64 = const() {"value":4}
  v59:u64 = int.add.wrap(v52,v58)
  v60:bool = compare.eq(v59,v51)
  branch v60 b5(v48,v49,v50,v53,v57) b7(v48,v49,v50,v51,v59,v53,v57)
block b5(v61:mutbuf,v62:mutbuf,v63:u64,v64:u64,v65:u64)
  v66:u64 = const() {"value":3596551104}
  v67:bool = compare.eq(v65,v66)
  branch v67 b6(v61,v62,v63,v64) b9(v61,v62)
block b6(v68:mutbuf,v69:mutbuf,v70:u64,v71:u64)
  v72:u64 = const() {"value":12228641}
  v73:bool = compare.eq(v70,v72)
  v74:u64 = const() {"value":12830857}
  v75:u64 = const() {"value":12843145}
  v76:u64 = select(v73,v74,v75)
  v77:usize = int.cast(v71) {"mode":"wrap"}
  _ = buffer.store.u64.le(v69,v77,v76)
  v78:u64 = const() {"value":3}
  v79:u64 = int.add.wrap(v71,v78)
  ret(v79)
block b7(v80:mutbuf,v81:mutbuf,v82:u64,v83:u64,v84:u64,v85:u64,v86:u64)
  v87:u64 = call(v81,v85,v86,v82) {"function":"f11"}
  v88:u64 = const() {"value":0}
  v89:bool = compare.eq(v87,v88)
  branch v89 b9(v80,v81) b4(v80,v81,v82,v83,v84,v87)
block b9(v90:mutbuf,v91:mutbuf)
  v92:u64 = const() {"value":0}
  ret(v92)
end
fn f11(v0:mutbuf,v1:u64,v2:u64,v3:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64,v2:u64,v3:u64)
  v4:u64 = const() {"value":31}
  v5:u64 = bit.and(v2,v4)
  v6:u64 = const() {"value":5}
  v7:u64 = int.shr.checked(v2,v6)
  v8:u64 = const() {"value":31}
  v9:u64 = bit.and(v7,v8)
  v10:u64 = const() {"value":16}
  v11:u64 = int.shr.checked(v2,v10)
  v12:u64 = const() {"value":31}
  v13:u64 = bit.and(v11,v12)
  v14:u64 = const() {"value":10}
  v15:u64 = int.shr.checked(v2,v14)
  v16:u64 = const() {"value":31}
  v17:u64 = bit.and(v15,v16)
  v18:u64 = const() {"value":7}
  v19:u64 = bit.and(v5,v18)
  v20:u64 = const() {"value":2}
  v21:u64 = int.shl.checked(v19,v20)
  v22:u64 = int.shr.checked(v3,v21)
  v23:u64 = const() {"value":15}
  v24:u64 = bit.and(v22,v23)
  v25:u64 = const() {"value":7}
  v26:u64 = bit.and(v9,v25)
  v27:u64 = const() {"value":2}
  v28:u64 = int.shl.checked(v26,v27)
  v29:u64 = int.shr.checked(v3,v28)
  v30:u64 = const() {"value":15}
  v31:u64 = bit.and(v29,v30)
  v32:u64 = const() {"value":7}
  v33:u64 = bit.and(v13,v32)
  v34:u64 = const() {"value":2}
  v35:u64 = int.shl.checked(v33,v34)
  v36:u64 = int.shr.checked(v3,v35)
  v37:u64 = const() {"value":15}
  v38:u64 = bit.and(v36,v37)
  v39:u64 = const() {"value":4290772992}
  v40:u64 = bit.and(v2,v39)
  v41:u64 = const() {"value":1384120320}
  v42:bool = compare.eq(v40,v41)
  v43:u64 = const() {"value":5}
  v44:u64 = int.shr.checked(v2,v43)
  v45:u64 = const() {"value":65535}
  v46:u64 = bit.and(v44,v45)
  v47:u64 = const() {"value":21}
  v48:u64 = int.shr.checked(v2,v47)
  v49:u64 = const() {"value":1}
  v50:u64 = bit.and(v48,v49)
  v51:u64 = const() {"value":4}
  v52:u64 = int.shl.checked(v50,v51)
  v53:u64 = int.shl.checked(v46,v52)
  v54:u64 = const() {"value":5}
  v55:bool = compare.le(v5,v54)
  v56:bool = bool.and(v42,v55)
  branch v56 b1(v0,v1,v24,v53) b2(v0,v1,v2,v5,v9,v13,v17,v24,v31,v38,v40)
block b1(v57:mutbuf,v58:u64,v59:u64,v60:u64)
  v61:u64 = const() {"value":7}
  v62:u64 = bit.and(v59,v61)
  v63:u64 = const() {"value":184}
  v64:u64 = int.add.wrap(v63,v62)
  v65:u64 = const() {"value":8}
  v66:u64 = int.shl.checked(v60,v65)
  v67:u64 = bit.or(v64,v66)
  v68:u64 = const() {"value":8}
  v69:bool = compare.lt(v59,v68)
  v70:u64 = const() {"value":8}
  v71:u64 = int.shl.checked(v67,v70)
  v72:u64 = const() {"value":65}
  v73:u64 = bit.or(v72,v71)
  v74:u64 = select(v69,v67,v73)
  v75:usize = int.cast(v58) {"mode":"wrap"}
  _ = buffer.store.u64.le(v57,v75,v74)
  v76:u64 = const() {"value":5}
  v77:u64 = const() {"value":6}
  v78:u64 = select(v69,v76,v77)
  v79:u64 = int.add.wrap(v58,v78)
  ret(v79)
block b2(v80:mutbuf,v81:u64,v82:u64,v83:u64,v84:u64,v85:u64,v86:u64,v87:u64,v88:u64,v89:u64,v90:u64)
  v91:u64 = const() {"value":5}
  v92:bool = compare.le(v83,v91)
  v93:u64 = const() {"value":5}
  v94:bool = compare.le(v84,v93)
  v95:bool = bool.and(v92,v94)
  v96:u64 = const() {"value":285212672}
  v97:bool = compare.eq(v90,v96)
  v98:bool = bool.and(v95,v97)
  v99:u64 = const() {"value":10}
  v100:u64 = int.shr.checked(v82,v99)
  v101:u64 = const() {"value":4095}
  v102:u64 = bit.and(v100,v101)
  v103:u64 = const() {"value":5}
  v104:bool = compare.le(v85,v103)
  v105:bool = bool.and(v95,v104)
  branch v98 b3(v80,v81,v87,v88,v102) b4(v80,v81,v87,v88,v89,v82,v86,v105)
block b3(v106:mutbuf,v107:u64,v108:u64,v109:u64,v110:u64)
  v111:u64 = call(v106,v107,v108,v109) {"function":"f14"}
  v112:u64 = const() {"value":128}
  v113:bool = compare.lt(v110,v112)
  v114:u64 = const() {"value":131}
  v115:u64 = const() {"value":129}
  v116:u64 = select(v113,v114,v115)
  v117:u64 = const() {"value":0}
  v118:u64 = call(v106,v111,v116,v117,v108) {"function":"f13"}
  v119:usize = int.cast(v118) {"mode":"wrap"}
  _ = buffer.store.u64.le(v106,v119,v110)
  v120:u64 = const() {"value":1}
  v121:u64 = const() {"value":4}
  v122:u64 = select(v113,v120,v121)
  v123:u64 = int.add.wrap(v118,v122)
  ret(v123)
block b4(v124:mutbuf,v125:u64,v126:u64,v127:u64,v128:u64,v129:u64,v130:u64,v131:bool)
  v132:u64 = const() {"value":4292934656}
  v133:u64 = bit.and(v129,v132)
  v134:u64 = const() {"value":4292902912}
  v135:u64 = bit.and(v129,v134)
  v136:u64 = const() {"value":184549376}
  v137:bool = compare.eq(v135,v136)
  v138:u64 = const() {"value":3}
  v139:bool = compare.le(v130,v138)
  v140:bool = bool.and(v137,v139)
  v141:u64 = const() {"value":1258291200}
  v142:bool = compare.eq(v133,v141)
  v143:u64 = const() {"value":453016576}
  v144:bool = compare.eq(v133,v143)
  v145:bool = bool.or(v142,v144)
  v146:bool = bool.or(v140,v145)
  v147:bool = bool.and(v131,v146)
  branch v147 b5(v124,v125,v126,v127,v128,v130,v133,v140) b6(v124)
block b5(v148:mutbuf,v149:u64,v150:u64,v151:u64,v152:u64,v153:u64,v154:u64,v155:bool)
  v156:u64 = const() {"value":1258291200}
  v157:bool = compare.eq(v154,v156)
  v158:u64 = const() {"value":41}
  v159:u64 = const() {"value":44815}
  v160:u64 = select(v157,v158,v159)
  v161:u64 = const() {"value":1}
  v162:u64 = select(v155,v161,v160)
  v163:u64 = call(v148,v149,v162,v150,v151,v152,v153) {"function":"f12"}
  ret(v163)
block b6(v164:mutbuf)
  v165:u64 = const() {"value":0}
  ret(v165)
end
fn f12(v0:mutbuf,v1:u64,v2:u64,v3:u64,v4:u64,v5:u64,v6:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64,v2:u64,v3:u64,v4:u64,v5:u64,v6:u64)
  v7:u64 = const() {"value":1}
  v8:bool = compare.eq(v2,v7)
  v9:u64 = const() {"value":0}
  v10:bool = compare.ne(v6,v9)
  v11:bool = compare.ne(v3,v4)
  v12:bool = compare.ne(v3,v5)
  v13:bool = bool.and(v11,v12)
  v14:bool = bool.or(v10,v13)
  v15:bool = bool.and(v8,v14)
  branch v15 b1(v0,v1,v3,v4,v5,v6) b2(v0,v1,v2,v3,v4,v5)
block b1(v16:mutbuf,v17:u64,v18:u64,v19:u64,v20:u64,v21:u64)
  v22:u64 = const() {"value":3}
  v23:u64 = int.shr.checked(v18,v22)
  v24:u64 = const() {"value":2}
  v25:u64 = int.shl.checked(v23,v24)
  v26:u64 = const() {"value":3}
  v27:u64 = int.shr.checked(v20,v26)
  v28:u64 = const() {"value":1}
  v29:u64 = int.shl.checked(v27,v28)
  v30:u64 = const() {"value":3}
  v31:u64 = int.shr.checked(v19,v30)
  v32:u64 = const() {"value":64}
  v33:u64 = bit.or(v32,v25)
  v34:u64 = bit.or(v33,v29)
  v35:u64 = bit.or(v34,v31)
  v36:u64 = const() {"value":7}
  v37:u64 = bit.and(v18,v36)
  v38:u64 = const() {"value":3}
  v39:u64 = int.shl.checked(v37,v38)
  v40:u64 = const() {"value":4}
  v41:u64 = bit.or(v40,v39)
  v42:u64 = const() {"value":6}
  v43:u64 = int.shl.checked(v21,v42)
  v44:u64 = const() {"value":7}
  v45:u64 = bit.and(v20,v44)
  v46:u64 = const() {"value":3}
  v47:u64 = int.shl.checked(v45,v46)
  v48:u64 = const() {"value":7}
  v49:u64 = bit.and(v19,v48)
  v50:u64 = bit.or(v43,v47)
  v51:u64 = bit.or(v50,v49)
  v52:u64 = const() {"value":8}
  v53:u64 = int.shl.checked(v41,v52)
  v54:u64 = const() {"value":16}
  v55:u64 = int.shl.checked(v51,v54)
  v56:u64 = const() {"value":141}
  v57:u64 = bit.or(v56,v53)
  v58:u64 = bit.or(v57,v55)
  v59:u64 = const() {"value":64}
  v60:bool = compare.eq(v35,v59)
  v61:u64 = const() {"value":8}
  v62:u64 = int.shl.checked(v58,v61)
  v63:u64 = bit.or(v35,v62)
  v64:u64 = select(v60,v58,v63)
  v65:usize = int.cast(v17) {"mode":"wrap"}
  _ = buffer.store.u64.le(v16,v65,v64)
  v66:u64 = const() {"value":3}
  v67:u64 = const() {"value":4}
  v68:u64 = select(v60,v66,v67)
  v69:u64 = int.add.wrap(v17,v68)
  ret(v69)
block b2(v70:mutbuf,v71:u64,v72:u64,v73:u64,v74:u64,v75:u64)
  v76:u64 = const() {"value":41}
  v77:bool = compare.eq(v72,v76)
  v78:bool = compare.eq(v73,v75)
  v79:bool = compare.ne(v73,v74)
  v80:bool = bool.and(v77,v78)
  v81:bool = bool.and(v80,v79)
  branch v81 b3(v70,v71,v73,v74,v75) b4(v70,v71,v72,v73,v74,v75)
block b3(v82:mutbuf,v83:u64,v84:u64,v85:u64,v86:u64)
  v87:u64 = const() {"value":0}
  v88:u64 = call(v82,v83,v87,v85) {"function":"f14"}
  v89:u64 = const() {"value":41}
  v90:u64 = const() {"value":0}
  v91:u64 = call(v82,v88,v89,v86,v90) {"function":"f13"}
  v92:u64 = const() {"value":0}
  v93:u64 = call(v82,v91,v84,v92) {"function":"f14"}
  ret(v93)
block b4(v94:mutbuf,v95:u64,v96:u64,v97:u64,v98:u64,v99:u64)
  v100:u64 = const() {"value":41}
  v101:bool = compare.ne(v96,v100)
  v102:bool = compare.eq(v97,v99)
  v103:bool = bool.and(v101,v102)
  v104:u64 = select(v103,v99,v98)
  v105:u64 = call(v94,v95,v97,v104) {"function":"f14"}
  v106:u64 = select(v103,v98,v99)
  v107:u64 = const() {"value":44815}
  v108:bool = compare.eq(v96,v107)
  v109:u64 = select(v108,v97,v106)
  v110:u64 = select(v108,v106,v97)
  v111:u64 = call(v94,v105,v96,v109,v110) {"function":"f13"}
  ret(v111)
end
fn f13(v0:mutbuf,v1:u64,v2:u64,v3:u64,v4:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64,v2:u64,v3:u64,v4:u64)
  v5:u64 = const() {"value":3}
  v6:u64 = int.shr.checked(v3,v5)
  v7:u64 = const() {"value":2}
  v8:u64 = int.shl.checked(v6,v7)
  v9:u64 = const() {"value":3}
  v10:u64 = int.shr.checked(v4,v9)
  v11:u64 = const() {"value":64}
  v12:u64 = bit.or(v11,v8)
  v13:u64 = bit.or(v12,v10)
  v14:u64 = const() {"value":64}
  v15:bool = compare.eq(v13,v14)
  v16:u64 = const() {"value":7}
  v17:u64 = bit.and(v3,v16)
  v18:u64 = const() {"value":3}
  v19:u64 = int.shl.checked(v17,v18)
  v20:u64 = const() {"value":7}
  v21:u64 = bit.and(v4,v20)
  v22:u64 = const() {"value":192}
  v23:u64 = bit.or(v22,v19)
  v24:u64 = bit.or(v23,v21)
  v25:u64 = const() {"value":44815}
  v26:bool = compare.eq(v2,v25)
  v27:u64 = const() {"value":16}
  v28:u64 = const() {"value":8}
  v29:u64 = select(v26,v27,v28)
  v30:u64 = int.shl.checked(v24,v29)
  v31:u64 = bit.or(v2,v30)
  v32:u64 = const() {"value":8}
  v33:u64 = int.shl.checked(v31,v32)
  v34:u64 = bit.or(v13,v33)
  v35:u64 = select(v15,v31,v34)
  v36:usize = int.cast(v1) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v36,v35)
  v37:u64 = const() {"value":0}
  v38:u64 = const() {"value":1}
  v39:u64 = select(v15,v37,v38)
  v40:u64 = const() {"value":3}
  v41:u64 = const() {"value":2}
  v42:u64 = select(v26,v40,v41)
  v43:u64 = int.add.wrap(v39,v42)
  v44:u64 = int.add.wrap(v1,v43)
  ret(v44)
end
fn f14(v0:mutbuf,v1:u64,v2:u64,v3:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64,v2:u64,v3:u64)
  v4:bool = compare.eq(v2,v3)
  branch v4 b1(v0,v1) b2(v0,v1,v2,v3)
block b1(v5:mutbuf,v6:u64)
  ret(v6)
block b2(v7:mutbuf,v8:u64,v9:u64,v10:u64)
  v11:u64 = const() {"value":137}
  v12:u64 = call(v7,v8,v11,v10,v9) {"function":"f13"}
  ret(v12)
end
