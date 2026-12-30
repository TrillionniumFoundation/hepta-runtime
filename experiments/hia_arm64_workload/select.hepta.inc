hia-asm.v1 hepta.hia.program.v9 selfhost_exec
fn f0(v0:readbuf,v1:mutbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:mutbuf)
  v3:usize = buffer.len(v0)
  v4:u64 = int.cast(v3) {"mode":"wrap"}
  v5:u64 = const() {"value":32}
  v6:bool = compare.lt(v4,v5)
  v7:usize = buffer.len(v1)
  v8:u64 = int.cast(v7) {"mode":"wrap"}
  v9:u64 = const() {"value":40}
  v10:bool = compare.lt(v8,v9)
  v11:bool = bool.or(v6,v10)
  branch v11 b1(v0,v1,v2) b2(v0,v1,v2)
block b1(v12:readbuf,v13:mutbuf,v14:mutbuf)
  v15:u64 = const() {"value":4294967295}
  v16:u32 = int.cast(v15) {"mode":"wrap"}
  ret(v16)
block b2(v17:readbuf,v18:mutbuf,v19:mutbuf)
  v20:u64 = const() {"value":0}
  v21:usize = int.cast(v20) {"mode":"wrap"}
  v22:u64 = buffer.load.u64.le(v17,v21)
  v23:u64 = const() {"value":8}
  v24:usize = int.cast(v23) {"mode":"wrap"}
  v25:u64 = buffer.load.u64.le(v17,v24)
  v26:u64 = const() {"value":16}
  v27:usize = int.cast(v26) {"mode":"wrap"}
  v28:u64 = buffer.load.u64.le(v17,v27)
  v29:u64 = const() {"value":24}
  v30:usize = int.cast(v29) {"mode":"wrap"}
  v31:u64 = buffer.load.u64.le(v17,v30)
  v32:u64 = const() {"value":3544429978592561480}
  v33:bool = compare.eq(v22,v32)
  v34:u64 = const() {"value":9}
  v35:bool = compare.lt(v25,v34)
  v36:u64 = const() {"value":9}
  v37:bool = compare.lt(v28,v36)
  v38:u64 = const() {"value":4294967296}
  v39:bool = compare.lt(v31,v38)
  v40:usize = buffer.len(v17)
  v41:u64 = int.cast(v40) {"mode":"wrap"}
  v42:u64 = const() {"value":144}
  v43:u64 = int.mul.wrap(v25,v42)
  v44:u64 = const() {"value":32}
  v45:u64 = int.add.wrap(v44,v43)
  v46:bool = compare.eq(v41,v45)
  v47:bool = bool.and(v33,v35)
  v48:bool = bool.and(v47,v37)
  v49:bool = bool.and(v48,v39)
  v50:bool = bool.and(v49,v46)
  branch v50 b3(v17,v18,v19,v25,v28,v31) b1(v17,v18,v19)
block b3(v51:readbuf,v52:mutbuf,v53:mutbuf,v54:u64,v55:u64,v56:u64)
  v57:u64 = const() {"value":1}
  v58:u64 = int.shl.checked(v57,v54)
  v59:u64 = const() {"value":0}
  v60:u64 = const() {"value":0}
  v61:u64 = const() {"value":2251799813685248}
  v62:u64 = const() {"value":0}
  v63:u64 = const() {"value":0}
  jump b4(v51,v52,v53,v54,v55,v56,v58,v59,v60,v61,v62,v63)
block b4(v64:readbuf,v65:mutbuf,v66:mutbuf,v67:u64,v68:u64,v69:u64,v70:u64,v71:u64,v72:u64,v73:u64,v74:u64,v75:u64)
  v76:bool = compare.lt(v71,v70)
  v77:u64 = const() {"value":0}
  v78:u64 = const() {"value":0}
  v79:u64 = const() {"value":0}
  branch v76 b5(v64,v65,v66,v67,v68,v69,v70,v71,v72,v73,v74,v75,v77,v78,v79) b9(v64,v65,v66,v72,v73,v74,v75)
block b5(v80:readbuf,v81:mutbuf,v82:mutbuf,v83:u64,v84:u64,v85:u64,v86:u64,v87:u64,v88:u64,v89:u64,v90:u64,v91:u64,v92:u64,v93:u64,v94:u64)
  v95:bool = compare.lt(v92,v83)
  branch v95 b6(v80,v81,v82,v83,v84,v85,v86,v87,v88,v89,v90,v91,v92,v93,v94) b7(v80,v81,v82,v83,v84,v85,v86,v87,v88,v89,v90,v91,v93,v94)
block b6(v96:readbuf,v97:mutbuf,v98:mutbuf,v99:u64,v100:u64,v101:u64,v102:u64,v103:u64,v104:u64,v105:u64,v106:u64,v107:u64,v108:u64,v109:u64,v110:u64)
  v111:u64 = const() {"value":144}
  v112:u64 = int.mul.wrap(v108,v111)
  v113:u64 = const() {"value":32}
  v114:u64 = int.add.wrap(v113,v112)
  v115:u64 = int.shr.checked(v103,v108)
  v116:u64 = const() {"value":1}
  v117:u64 = bit.and(v115,v116)
  v118:usize = int.cast(v114) {"mode":"wrap"}
  v119:u64 = buffer.load.u64.le(v96,v118)
  v120:u64 = const() {"value":8}
  v121:u64 = int.add.wrap(v114,v120)
  v122:usize = int.cast(v121) {"mode":"wrap"}
  v123:u64 = buffer.load.u64.le(v96,v122)
  v124:u64 = const() {"value":65536}
  v125:bool = compare.lt(v119,v124)
  v126:u64 = const() {"value":4294967296}
  v127:bool = compare.lt(v123,v126)
  v128:bool = bool.and(v125,v127)
  v129:u64 = const() {"value":1}
  v130:u64 = int.add.wrap(v108,v129)
  v131:u64 = int.add.wrap(v109,v117)
  v132:u64 = int.mul.wrap(v117,v123)
  v133:u64 = int.add.wrap(v110,v132)
  branch v128 b5(v96,v97,v98,v99,v100,v101,v102,v103,v104,v105,v106,v107,v130,v131,v133) b1(v96,v97,v98)
block b7(v134:readbuf,v135:mutbuf,v136:mutbuf,v137:u64,v138:u64,v139:u64,v140:u64,v141:u64,v142:u64,v143:u64,v144:u64,v145:u64,v146:u64,v147:u64)
  v148:u64 = call(v134,v137,v141) {"function":"f1"}
  v149:u64 = const() {"value":0}
  v150:bool = compare.eq(v148,v149)
  branch v150 b1(v134,v135,v136) b8(v134,v135,v136,v137,v138,v139,v140,v141,v142,v143,v144,v145,v146,v147,v148)
block b8(v151:readbuf,v152:mutbuf,v153:mutbuf,v154:u64,v155:u64,v156:u64,v157:u64,v158:u64,v159:u64,v160:u64,v161:u64,v162:u64,v163:u64,v164:u64,v165:u64)
  v166:bool = compare.lt(v160,v165)
  v167:bool = compare.eq(v160,v165)
  v168:bool = compare.lt(v164,v161)
  v169:bool = compare.eq(v164,v161)
  v170:bool = compare.lt(v163,v162)
  v171:bool = bool.and(v169,v170)
  v172:bool = bool.or(v168,v171)
  v173:bool = bool.and(v167,v172)
  v174:bool = bool.or(v166,v173)
  v175:u64 = const() {"value":1}
  v176:u64 = int.add.wrap(v155,v175)
  v177:bool = compare.lt(v163,v176)
  v178:u64 = const() {"value":1}
  v179:u64 = int.add.wrap(v156,v178)
  v180:bool = compare.lt(v164,v179)
  v181:bool = bool.and(v177,v180)
  v182:bool = bool.and(v181,v174)
  v183:u64 = const() {"value":1}
  v184:u64 = int.add.wrap(v158,v183)
  v185:u64 = select(v182,v158,v159)
  v186:u64 = select(v182,v165,v160)
  v187:u64 = select(v182,v164,v161)
  v188:u64 = select(v182,v163,v162)
  jump b4(v151,v152,v153,v154,v155,v156,v157,v184,v185,v186,v187,v188)
block b9(v189:readbuf,v190:mutbuf,v191:mutbuf,v192:u64,v193:u64,v194:u64,v195:u64)
  v196:u64 = const() {"value":0}
  v197:usize = int.cast(v196) {"mode":"wrap"}
  v198:u64 = const() {"value":3544416767373822280}
  _ = buffer.store.u64.le(v190,v197,v198)
  v200:u64 = const() {"value":8}
  v201:usize = int.cast(v200) {"mode":"wrap"}
  _ = buffer.store.u64.le(v190,v201,v192)
  v203:u64 = const() {"value":2251799813685248}
  v204:u64 = int.sub.wrap(v193,v203)
  v205:u64 = const() {"value":16}
  v206:usize = int.cast(v205) {"mode":"wrap"}
  _ = buffer.store.u64.le(v190,v206,v204)
  v208:u64 = const() {"value":24}
  v209:usize = int.cast(v208) {"mode":"wrap"}
  _ = buffer.store.u64.le(v190,v209,v194)
  v211:u64 = const() {"value":32}
  v212:usize = int.cast(v211) {"mode":"wrap"}
  _ = buffer.store.u64.le(v190,v212,v195)
  v214:u64 = const() {"value":40}
  v215:u32 = int.cast(v214) {"mode":"wrap"}
  ret(v215)
end
fn f1(v0:readbuf,v1:u64,v2:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:u64,v2:u64)
  v3:u64 = const() {"value":0}
  v4:u64 = const() {"value":4503599627370496}
  jump b1(v0,v1,v2,v3,v4)
block b1(v5:readbuf,v6:u64,v7:u64,v8:u64,v9:u64)
  v10:u64 = const() {"value":16}
  v11:bool = compare.lt(v8,v10)
  v12:u64 = const() {"value":0}
  v13:u64 = const() {"value":2251799813685248}
  branch v11 b2(v5,v6,v7,v8,v9,v12,v13) b6(v5,v9)
block b2(v14:readbuf,v15:u64,v16:u64,v17:u64,v18:u64,v19:u64,v20:u64)
  v21:bool = compare.lt(v19,v15)
  branch v21 b3(v14,v15,v16,v17,v18,v19,v20) b5(v14,v15,v16,v17,v18,v20)
block b3(v22:readbuf,v23:u64,v24:u64,v25:u64,v26:u64,v27:u64,v28:u64)
  v29:u64 = int.shr.checked(v24,v27)
  v30:u64 = const() {"value":1}
  v31:u64 = bit.and(v29,v30)
  v32:u64 = const() {"value":1}
  v33:bool = compare.eq(v31,v32)
  v34:u64 = const() {"value":1}
  v35:u64 = int.add.wrap(v27,v34)
  branch v33 b4(v22,v23,v24,v25,v26,v27,v28) b2(v22,v23,v24,v25,v26,v35,v28)
block b4(v36:readbuf,v37:u64,v38:u64,v39:u64,v40:u64,v41:u64,v42:u64)
  v43:u64 = const() {"value":144}
  v44:u64 = int.mul.wrap(v41,v43)
  v45:u64 = const() {"value":32}
  v46:u64 = int.add.wrap(v45,v44)
  v47:usize = int.cast(v46) {"mode":"wrap"}
  v48:u64 = buffer.load.u64.le(v36,v47)
  v49:u64 = const() {"value":16}
  v50:u64 = int.add.wrap(v46,v49)
  v51:u64 = const() {"value":8}
  v52:u64 = int.mul.wrap(v39,v51)
  v53:u64 = int.add.wrap(v50,v52)
  v54:usize = int.cast(v53) {"mode":"wrap"}
  v55:u64 = buffer.load.u64.le(v36,v54)
  v56:u64 = const() {"value":4294967296}
  v57:u64 = int.sub.wrap(v55,v56)
  v58:u64 = int.mul.wrap(v48,v57)
  v59:u64 = const() {"value":0}
  v60:bool = compare.lt(v59,v55)
  v61:u64 = const() {"value":8589934592}
  v62:bool = compare.lt(v55,v61)
  v63:bool = bool.and(v60,v62)
  v64:u64 = const() {"value":1}
  v65:u64 = int.add.wrap(v41,v64)
  v66:u64 = int.add.wrap(v42,v58)
  branch v63 b2(v36,v37,v38,v39,v40,v65,v66) b7(v36)
block b5(v67:readbuf,v68:u64,v69:u64,v70:u64,v71:u64,v72:u64)
  v73:u64 = const() {"value":1}
  v74:u64 = int.add.wrap(v70,v73)
  v75:bool = compare.lt(v72,v71)
  v76:u64 = select(v75,v72,v71)
  jump b1(v67,v68,v69,v74,v76)
block b6(v77:readbuf,v78:u64)
  ret(v78)
block b7(v79:readbuf)
  v80:u64 = const() {"value":0}
  ret(v80)
end
