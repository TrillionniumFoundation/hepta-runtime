fn f11(v0:mutbuf,v1:u64,v2:u64,v3:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64,v2:u64,v3:u64)
  v4:u64 = const() {"value":31}
  v5:u64 = bit.and(v2,v4)
  v6:u64 = const() {"value":5}
  v7:u64 = int.shr.checked(v2,v6)
  v8:u64 = bit.and(v7,v4)
  v9:u64 = const() {"value":16}
  v10:u64 = int.shr.checked(v2,v9)
  v11:u64 = bit.and(v10,v4)
  v12:u64 = const() {"value":4292934656}
  v13:u64 = bit.and(v2,v12)
  v14:u64 = const() {"value":721420288}
  v15:bool = compare.eq(v13,v14)
  v16:u64 = const() {"value":1795162112}
  v17:bool = compare.eq(v13,v16)
  v18:bool = compare.eq(v5,v4)
  v19:bool = bool.and(v17,v18)
  v20:u64 = const() {"value":169869312}
  v21:bool = compare.eq(v13,v20)
  v22:u64 = const() {"value":184549376}
  v23:bool = compare.eq(v13,v22)
  v24:bool = bool.or(v23,v15)
  v25:u64 = const() {"value":453016576}
  v26:bool = compare.eq(v13,v25)
  v27:u64 = const() {"value":1258291200}
  v28:bool = compare.eq(v13,v27)
  v29:u64 = const() {"value":167772160}
  v30:bool = compare.eq(v13,v29)
  v31:bool = bool.or(v30,v21)
  v32:u64 = const() {"value":704643072}
  v33:bool = compare.eq(v13,v32)
  v34:u64 = const() {"value":1241513984}
  v35:bool = compare.eq(v13,v34)
  v36:u64 = const() {"value":59}
  v37:u64 = const() {"value":0}
  v38:u64 = select(v19,v36,v37)
  v39:u64 = const() {"value":51}
  v40:u64 = select(v35,v39,v38)
  v41:u64 = const() {"value":11}
  v42:u64 = select(v33,v41,v40)
  v43:u64 = const() {"value":35}
  v44:u64 = select(v31,v43,v42)
  v45:u64 = const() {"value":43}
  v46:u64 = select(v28,v45,v44)
  v47:u64 = const() {"value":44815}
  v48:u64 = select(v26,v47,v46)
  v49:u64 = const() {"value":3}
  v50:u64 = select(v24,v49,v48)
  v51:u64 = const() {"value":9}
  v52:bool = compare.le(v8,v51)
  v53:bool = compare.le(v11,v51)
  v54:bool = compare.le(v5,v51)
  v55:bool = bool.or(v54,v19)
  v56:bool = compare.ne(v50,v37)
  v57:bool = bool.and(v52,v53)
  v58:bool = bool.and(v57,v55)
  v59:bool = bool.and(v58,v56)
  branch v59 b1(v0,v1,v3,v5,v8,v11,v50,v15,v19,v21) b6(v0,v1,v3,v2,v5,v8,v11)
block b1(v60:mutbuf,v61:u64,v62:u64,v63:u64,v64:u64,v65:u64,v66:u64,v67:bool,v68:bool,v69:bool)
  v70:u64 = select(v69,v65,v64)
  v71:u64 = const() {"value":139}
  v72:u64 = call(v60,v61,v62,v71,v70) {"function":"f12"}
  v73:usize = int.cast(v72) {"mode":"wrap"}
  v74:u64 = const() {"value":53495}
  _ = buffer.store.u64.le(v60,v73,v74)
  v75:u64 = const() {"value":2}
  v76:u64 = const() {"value":0}
  v77:u64 = select(v69,v75,v76)
  v78:u64 = int.add.wrap(v72,v77)
  v79:u64 = select(v69,v64,v65)
  v80:u64 = call(v60,v78,v62,v66,v79) {"function":"f12"}
  branch v68 b2(v60,v80,v62) b3(v60,v80,v62,v63,v67)
block b2(v81:mutbuf,v82:u64,v83:u64)
  v84:u64 = const() {"value":147}
  v85:u64 = call(v81,v82,v83,v84) {"function":"f14"}
  ret(v85)
block b3(v86:mutbuf,v87:u64,v88:u64,v89:u64,v90:bool)
  v91:u64 = const() {"value":137}
  v92:u64 = call(v86,v87,v88,v91,v89) {"function":"f12"}
  branch v90 b4(v86,v92,v88) b5(v86,v92)
block b4(v93:mutbuf,v94:u64,v95:u64)
  v96:u64 = const() {"value":146}
  v97:u64 = call(v93,v94,v95,v96) {"function":"f14"}
  ret(v97)
block b5(v98:mutbuf,v99:u64)
  ret(v99)
block b6(v100:mutbuf,v101:u64,v102:u64,v103:u64,v104:u64,v105:u64,v106:u64)
  v107:u64 = call(v100,v101,v102,v103,v104,v105,v106) {"function":"f15"}
  ret(v107)
end
fn f12(v0:mutbuf,v1:u64,v2:u64,v3:u64,v4:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64,v2:u64,v3:u64,v4:u64)
  v5:u64 = const() {"value":24}
  v6:u64 = int.shr.checked(v2,v5)
  v7:u64 = const() {"value":6}
  v8:u64 = int.sub.wrap(v4,v7)
  v9:u64 = const() {"value":2}
  v10:u64 = int.shl.checked(v8,v9)
  v11:u64 = int.add.wrap(v6,v10)
  v12:u64 = const() {"value":15}
  v13:u64 = bit.and(v4,v12)
  v14:u64 = int.shl.checked(v13,v9)
  v15:u64 = int.shr.checked(v2,v14)
  v16:u64 = bit.and(v15,v12)
  v17:u64 = const() {"value":5}
  v18:bool = compare.lt(v17,v4)
  v19:bool = compare.le(v4,v17)
  v20:u64 = const() {"value":7}
  v21:bool = compare.lt(v20,v16)
  v22:bool = bool.and(v19,v21)
  v23:u64 = const() {"value":16}
  v24:u64 = int.shl.checked(v11,v23)
  v25:u64 = const() {"value":9284}
  v26:u64 = bit.or(v25,v24)
  v27:u64 = bit.and(v16,v20)
  v28:u64 = const() {"value":192}
  v29:u64 = bit.or(v28,v27)
  v30:u64 = select(v18,v26,v29)
  v31:u64 = const() {"value":255}
  v32:bool = compare.lt(v31,v3)
  v33:u64 = const() {"value":8}
  v34:u64 = select(v32,v23,v33)
  v35:u64 = int.shl.checked(v30,v34)
  v36:u64 = bit.or(v3,v35)
  v37:u64 = int.shl.checked(v36,v33)
  v38:u64 = const() {"value":65}
  v39:u64 = bit.or(v38,v37)
  v40:u64 = select(v22,v39,v36)
  v41:usize = int.cast(v1) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v41,v40)
  v42:u64 = const() {"value":1}
  v43:u64 = select(v32,v9,v42)
  v44:u64 = const() {"value":3}
  v45:u64 = select(v18,v44,v42)
  v46:u64 = const() {"value":0}
  v47:u64 = select(v22,v42,v46)
  v48:u64 = int.add.wrap(v45,v47)
  v49:u64 = int.add.wrap(v43,v48)
  v50:u64 = int.add.wrap(v1,v49)
  ret(v50)
end
fn f13(v0:mutbuf,v1:u64,v2:u64,v3:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64,v2:u64,v3:u64)
  v4:u64 = const() {"value":24}
  v5:u64 = int.shr.checked(v2,v4)
  v6:u64 = const() {"value":16}
  v7:u64 = int.add.wrap(v5,v6)
  v8:u64 = const() {"value":2}
  v9:bool = compare.lt(v3,v8)
  v10:u64 = const() {"value":3}
  v11:bool = compare.lt(v10,v3)
  v12:u64 = const() {"value":1}
  v13:u64 = const() {"value":0}
  v14:u64 = select(v9,v12,v13)
  v15:u64 = int.add.wrap(v7,v14)
  v16:u64 = int.shl.checked(v15,v4)
  v17:u64 = const() {"value":4297358464}
  v18:u64 = bit.or(v17,v16)
  v19:u64 = const() {"value":32}
  v20:u64 = int.shl.checked(v15,v19)
  v21:u64 = const() {"value":1100123767654}
  v22:u64 = bit.or(v21,v20)
  v23:u64 = select(v11,v22,v18)
  v24:usize = int.cast(v1) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v24,v23)
  v25:u64 = const() {"value":6}
  v26:u64 = const() {"value":5}
  v27:u64 = select(v11,v25,v26)
  v28:u64 = int.add.wrap(v1,v27)
  ret(v28)
end
fn f14(v0:mutbuf,v1:u64,v2:u64,v3:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64,v2:u64,v3:u64)
  v4:u64 = const() {"value":24}
  v5:u64 = int.shr.checked(v2,v4)
  v6:u64 = const() {"value":16}
  v7:u64 = int.add.wrap(v5,v6)
  v8:u64 = const() {"value":8}
  v9:u64 = int.shl.checked(v3,v8)
  v10:u64 = const() {"value":216140198445071}
  v11:u64 = bit.or(v10,v9)
  v12:usize = int.cast(v1) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v12,v11)
  v13:u64 = const() {"value":6}
  v14:u64 = int.add.wrap(v1,v13)
  v15:u64 = const() {"value":32}
  v16:u64 = int.shl.checked(v7,v15)
  v17:u64 = const() {"value":608471398}
  v18:u64 = bit.or(v17,v16)
  v19:usize = int.cast(v14) {"mode":"wrap"}
  _ = buffer.store.u64.le(v0,v19,v18)
  v20:u64 = const() {"value":11}
  v21:u64 = int.add.wrap(v1,v20)
  ret(v21)
end
fn f15(v0:mutbuf,v1:u64,v2:u64,v3:u64,v4:u64,v5:u64,v6:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64,v2:u64,v3:u64,v4:u64,v5:u64,v6:u64)
  v7:u64 = const() {"value":12}
  v8:u64 = int.shr.checked(v3,v7)
  v9:u64 = const() {"value":15}
  v10:u64 = bit.and(v8,v9)
  v11:u64 = const() {"value":3}
  v12:bool = compare.le(v10,v11)
  v13:u64 = const() {"value":8}
  v14:bool = compare.eq(v10,v13)
  v15:u64 = const() {"value":9}
  v16:bool = compare.eq(v10,v15)
  v17:bool = bool.or(v12,v14)
  v18:bool = bool.or(v17,v16)
  v19:bool = compare.le(v5,v15)
  v20:u64 = const() {"value":4294966303}
  v21:u64 = bit.and(v3,v20)
  v22:u64 = const() {"value":1912602655}
  v23:bool = compare.eq(v21,v22)
  v24:bool = bool.and(v19,v23)
  branch v24 b1(v0,v1,v2,v5) b2(v0,v1,v2,v3,v4,v5,v6,v10,v18)
block b1(v25:mutbuf,v26:u64,v27:u64,v28:u64)
  v29:u64 = const() {"value":139}
  v30:u64 = call(v25,v26,v27,v29,v28) {"function":"f12"}
  v31:usize = int.cast(v30) {"mode":"wrap"}
  v32:u64 = const() {"value":424}
  _ = buffer.store.u64.le(v25,v31,v32)
  v33:u64 = const() {"value":2}
  v34:u64 = int.add.wrap(v30,v33)
  v35:u64 = const() {"value":146}
  v36:u64 = call(v25,v34,v27,v35) {"function":"f14"}
  ret(v36)
block b2(v37:mutbuf,v38:u64,v39:u64,v40:u64,v41:u64,v42:u64,v43:u64,v44:u64,v45:bool)
  v46:u64 = const() {"value":4294966272}
  v47:u64 = bit.and(v40,v46)
  v48:u64 = const() {"value":1520381952}
  v49:bool = compare.eq(v47,v48)
  v50:u64 = const() {"value":4292873216}
  v51:u64 = bit.and(v40,v50)
  v52:u64 = const() {"value":444596224}
  v53:bool = compare.eq(v51,v52)
  v54:u64 = const() {"value":9}
  v55:bool = compare.le(v43,v54)
  v56:bool = bool.and(v53,v45)
  v57:bool = bool.and(v56,v55)
  v58:bool = bool.or(v49,v57)
  v59:bool = compare.le(v42,v54)
  v60:bool = compare.le(v41,v54)
  v61:bool = bool.and(v58,v59)
  v62:bool = bool.and(v61,v60)
  branch v62 b3(v37,v38,v39,v41,v42,v43,v44,v49) b7(v37,v38,v39,v40,v41,v42,v43,v44,v45)
block b3(v63:mutbuf,v64:u64,v65:u64,v66:u64,v67:u64,v68:u64,v69:u64,v70:bool)
  branch v70 b4(v63,v64,v65,v66,v67) b5(v63,v64,v65,v66,v67,v68,v69)
block b4(v71:mutbuf,v72:u64,v73:u64,v74:u64,v75:u64)
  v76:usize = int.cast(v72) {"mode":"wrap"}
  v77:u64 = const() {"value":1099511627704}
  _ = buffer.store.u64.le(v71,v76,v77)
  v78:u64 = const() {"value":5}
  v79:u64 = int.add.wrap(v72,v78)
  v80:u64 = const() {"value":3}
  jump b6(v71,v79,v73,v74,v75,v80)
block b5(v81:mutbuf,v82:u64,v83:u64,v84:u64,v85:u64,v86:u64,v87:u64)
  v88:u64 = const() {"value":139}
  v89:u64 = call(v81,v82,v83,v88,v86) {"function":"f12"}
  jump b6(v81,v89,v83,v84,v85,v87)
block b6(v90:mutbuf,v91:u64,v92:u64,v93:u64,v94:u64,v95:u64)
  v96:u64 = call(v90,v91,v92,v95) {"function":"f13"}
  v97:u64 = const() {"value":1}
  v98:u64 = bit.and(v95,v97)
  v99:u64 = const() {"value":0}
  v100:bool = compare.eq(v98,v99)
  v101:u64 = const() {"value":17423}
  v102:u64 = const() {"value":17679}
  v103:u64 = select(v100,v101,v102)
  v104:u64 = call(v90,v96,v92,v103,v94) {"function":"f12"}
  v105:u64 = const() {"value":137}
  v106:u64 = call(v90,v104,v92,v105,v93) {"function":"f12"}
  ret(v106)
block b7(v107:mutbuf,v108:u64,v109:u64,v110:u64,v111:u64,v112:u64,v113:u64,v114:u64,v115:bool)
  v116:u64 = const() {"value":4292873232}
  v117:u64 = bit.and(v110,v116)
  v118:u64 = const() {"value":2051014656}
  v119:bool = compare.eq(v117,v118)
  v120:u64 = const() {"value":9}
  v121:bool = compare.le(v112,v120)
  v122:bool = compare.le(v113,v120)
  v123:bool = bool.and(v119,v115)
  v124:bool = bool.and(v123,v121)
  v125:bool = bool.and(v124,v122)
  branch v125 b8(v107,v108,v109,v110,v112,v113,v114) b9(v107,v108,v109,v110,v111,v112,v113)
block b8(v126:mutbuf,v127:u64,v128:u64,v129:u64,v130:u64,v131:u64,v132:u64)
  v133:u64 = const() {"value":24}
  v134:u64 = int.shr.checked(v128,v133)
  v135:u64 = const() {"value":16}
  v136:u64 = int.add.wrap(v134,v135)
  v137:u64 = const() {"value":2}
  v138:u64 = int.add.wrap(v136,v137)
  v139:u64 = const() {"value":1}
  v140:u64 = int.shr.checked(v129,v139)
  v141:u64 = bit.and(v140,v139)
  v142:u64 = int.shr.checked(v129,v137)
  v143:u64 = bit.and(v142,v139)
  v144:u64 = const() {"value":32}
  v145:u64 = int.shl.checked(v138,v144)
  v146:u64 = const() {"value":40}
  v147:u64 = int.shl.checked(v141,v146)
  v148:u64 = const() {"value":48}
  v149:u64 = int.shl.checked(v143,v148)
  v150:u64 = const() {"value":608487270}
  v151:u64 = bit.or(v150,v145)
  v152:u64 = bit.or(v151,v147)
  v153:u64 = bit.or(v152,v149)
  v154:usize = int.cast(v127) {"mode":"wrap"}
  _ = buffer.store.u64.le(v126,v154,v153)
  v155:u64 = const() {"value":7}
  v156:u64 = int.add.wrap(v127,v155)
  v157:u64 = const() {"value":139}
  v158:u64 = call(v126,v156,v128,v157,v130) {"function":"f12"}
  v159:u64 = const() {"value":59}
  v160:u64 = call(v126,v158,v128,v159,v131) {"function":"f12"}
  v161:usize = int.cast(v160) {"mode":"wrap"}
  v162:u64 = const() {"value":216140198482703}
  _ = buffer.store.u64.le(v126,v161,v162)
  v163:u64 = const() {"value":6}
  v164:u64 = int.add.wrap(v160,v163)
  v165:u64 = call(v126,v164,v128,v132) {"function":"f13"}
  v166:u64 = bit.and(v132,v139)
  v167:bool = compare.eq(v166,v139)
  v168:u64 = const() {"value":155764133734}
  v169:u64 = const() {"value":155764199270}
  v170:u64 = select(v167,v168,v169)
  v171:u64 = int.shl.checked(v138,v146)
  v172:u64 = bit.or(v170,v171)
  v173:usize = int.cast(v165) {"mode":"wrap"}
  _ = buffer.store.u64.le(v126,v173,v172)
  v174:u64 = int.add.wrap(v165,v163)
  v175:u64 = int.shl.checked(v136,v144)
  v176:u64 = const() {"value":608471398}
  v177:u64 = bit.or(v176,v175)
  v178:usize = int.cast(v174) {"mode":"wrap"}
  _ = buffer.store.u64.le(v126,v178,v177)
  v179:u64 = const() {"value":11}
  v180:u64 = int.add.wrap(v165,v179)
  ret(v180)
block b9(v181:mutbuf,v182:u64,v183:u64,v184:u64,v185:u64,v186:u64,v187:u64)
  v188:u64 = call(v181,v182,v183,v184,v185,v186,v187) {"function":"f16"}
  ret(v188)
end
fn f16(v0:mutbuf,v1:u64,v2:u64,v3:u64,v4:u64,v5:u64,v6:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:mutbuf,v1:u64,v2:u64,v3:u64,v4:u64,v5:u64,v6:u64)
  v7:u64 = const() {"value":9}
  v8:bool = compare.le(v4,v7)
  branch v8 b1(v0,v1,v2,v3,v4,v5,v6) b7(v0)
block b1(v9:mutbuf,v10:u64,v11:u64,v12:u64,v13:u64,v14:u64,v15:u64)
  v16:u64 = const() {"value":4290772992}
  v17:u64 = bit.and(v12,v16)
  v18:u64 = const() {"value":1384120320}
  v19:bool = compare.eq(v17,v18)
  branch v19 b2(v9,v10,v11,v12,v13) b3(v9,v10,v11,v12,v13,v14,v15,v17)
block b2(v20:mutbuf,v21:u64,v22:u64,v23:u64,v24:u64)
  v25:u64 = const() {"value":5}
  v26:u64 = int.shr.checked(v23,v25)
  v27:u64 = const() {"value":65535}
  v28:u64 = bit.and(v26,v27)
  v29:u64 = const() {"value":21}
  v30:u64 = int.shr.checked(v23,v29)
  v31:u64 = const() {"value":1}
  v32:u64 = bit.and(v30,v31)
  v33:u64 = const() {"value":4}
  v34:u64 = int.shl.checked(v32,v33)
  v35:u64 = int.shl.checked(v28,v34)
  v36:u64 = const() {"value":8}
  v37:u64 = int.shl.checked(v35,v36)
  v38:u64 = const() {"value":184}
  v39:u64 = bit.or(v38,v37)
  v40:usize = int.cast(v21) {"mode":"wrap"}
  _ = buffer.store.u64.le(v20,v40,v39)
  v41:u64 = int.add.wrap(v21,v25)
  v42:u64 = const() {"value":137}
  v43:u64 = call(v20,v41,v22,v42,v24) {"function":"f12"}
  ret(v43)
block b3(v44:mutbuf,v45:u64,v46:u64,v47:u64,v48:u64,v49:u64,v50:u64,v51:u64)
  v52:u64 = const() {"value":9}
  v53:bool = compare.le(v49,v52)
  v54:u64 = const() {"value":285212672}
  v55:bool = compare.eq(v51,v54)
  v56:bool = bool.and(v53,v55)
  branch v56 b4(v44,v45,v46,v47,v48,v49) b5(v44,v45,v46,v47,v48,v49,v50)
block b4(v57:mutbuf,v58:u64,v59:u64,v60:u64,v61:u64,v62:u64)
  v63:u64 = const() {"value":139}
  v64:u64 = call(v57,v58,v59,v63,v62) {"function":"f12"}
  v65:u64 = const() {"value":10}
  v66:u64 = int.shr.checked(v60,v65)
  v67:u64 = const() {"value":4095}
  v68:u64 = bit.and(v66,v67)
  v69:u64 = const() {"value":8}
  v70:u64 = int.shl.checked(v68,v69)
  v71:u64 = const() {"value":5}
  v72:u64 = bit.or(v71,v70)
  v73:usize = int.cast(v64) {"mode":"wrap"}
  _ = buffer.store.u64.le(v57,v73,v72)
  v74:u64 = int.add.wrap(v64,v71)
  v75:u64 = const() {"value":137}
  v76:u64 = call(v57,v74,v59,v75,v61) {"function":"f12"}
  ret(v76)
block b5(v77:mutbuf,v78:u64,v79:u64,v80:u64,v81:u64,v82:u64,v83:u64)
  v84:u64 = const() {"value":9}
  v85:bool = compare.le(v82,v84)
  v86:bool = compare.le(v83,v84)
  v87:u64 = const() {"value":4292902912}
  v88:u64 = bit.and(v80,v87)
  v89:u64 = const() {"value":184549376}
  v90:bool = compare.eq(v88,v89)
  v91:bool = bool.and(v85,v86)
  v92:bool = bool.and(v91,v90)
  branch v92 b6(v77,v78,v79,v80,v81,v82,v83) b7(v77)
block b6(v93:mutbuf,v94:u64,v95:u64,v96:u64,v97:u64,v98:u64,v99:u64)
  v100:u64 = const() {"value":139}
  v101:u64 = call(v93,v94,v95,v100,v99) {"function":"f12"}
  v102:u64 = const() {"value":10}
  v103:u64 = int.shr.checked(v96,v102)
  v104:u64 = const() {"value":31}
  v105:u64 = bit.and(v103,v104)
  v106:u64 = const() {"value":16}
  v107:u64 = int.shl.checked(v105,v106)
  v108:u64 = const() {"value":57537}
  v109:u64 = bit.or(v108,v107)
  v110:usize = int.cast(v101) {"mode":"wrap"}
  _ = buffer.store.u64.le(v93,v110,v109)
  v111:u64 = const() {"value":3}
  v112:u64 = int.add.wrap(v101,v111)
  v113:u64 = call(v93,v112,v95,v111,v98) {"function":"f12"}
  v114:u64 = const() {"value":137}
  v115:u64 = call(v93,v113,v95,v114,v97) {"function":"f12"}
  ret(v115)
block b7(v116:mutbuf)
  v117:u64 = const() {"value":0}
  ret(v117)
end
