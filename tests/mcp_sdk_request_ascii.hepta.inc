
fn f3(v0:readbuf,v1:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:u64)
  jump b4(v0,v1)
block b4(v30:readbuf,v31:u64)
  v2:usize = buffer.len(v30)
  v3:u64 = int.cast(v2) {"mode":"wrap"}
  v4:bool = compare.lt(v31,v3)
  branch v4 b1(v30,v31) b3(v30,v31)
block b1(v5:readbuf,v6:u64)
  v7:usize = int.cast(v6) {"mode":"wrap"}
  v8:u8 = buffer.load(v5,v7)
  v9:u64 = int.cast(v8) {"mode":"wrap"}
  v10:u64 = const() {"value":32}
  v11:bool = compare.gt(v9,v10)
  branch v11 b3(v5,v6) b2(v5,v6,v9)
block b2(v12:readbuf,v13:u64,v14:u64)
  v15:u64 = const() {"value":32}
  v16:bool = compare.eq(v14,v15)
  v17:u64 = const() {"value":9}
  v18:bool = compare.eq(v14,v17)
  v19:bool = bool.or(v16,v18)
  v20:u64 = const() {"value":10}
  v21:bool = compare.eq(v14,v20)
  v22:bool = bool.or(v19,v21)
  v23:u64 = const() {"value":13}
  v24:bool = compare.eq(v14,v23)
  v25:bool = bool.or(v22,v24)
  v26:u64 = const() {"value":1}
  v27:u64 = int.add.wrap(v13,v26)
  branch v25 b4(v12,v27) b3(v12,v13)
block b3(v28:readbuf,v29:u64)
  ret(v29)
end
fn f22(v0:readbuf,v1:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:u64)
  v2:usize = buffer.len(v0)
  v3:u64 = int.cast(v2) {"mode":"wrap"}
  v4:bool = compare.ge(v1,v3)
  branch v4 b2(v0,v1,v4) b1(v0,v1)
block b1(v5:readbuf,v6:u64)
  v11:usize = int.cast(v6) {"mode":"wrap"}
  v12:u8 = buffer.load(v5,v11)
  v13:u64 = int.cast(v12) {"mode":"wrap"}
  v14:u64 = const() {"value":34}
  v15:bool = compare.ne(v13,v14)
  jump b2(v5,v6,v15)
block b2(v8:readbuf,v9:u64,v10:bool)
  branch v10 b3(v8) b4(v8,v9)
block b3(v16:readbuf)
  v20:u64 = const() {"value":18446744073709551615}
  ret(v20)
block b4(v18:readbuf,v19:u64)
  v21:u64 = const() {"value":1}
  v22:u64 = int.add.wrap(v19,v21)
  jump b5(v18,v22)
block b5(v23:readbuf,v24:u64)
  v25:usize = buffer.len(v23)
  v26:u64 = int.cast(v25) {"mode":"wrap"}
  v27:bool = compare.lt(v24,v26)
  branch v27 b70(v23,v24,v26) b7(v23)
block b70(v200:readbuf,v202:u64,v204:u64)
  v205:u64 = int.sub.wrap(v204,v202)
  v206:u64 = const() {"value":8}
  v207:bool = compare.ge(v205,v206)
  v208:u64 = const() {"value":4294967287}
  v209:bool = compare.le(v202,v208)
  v210:bool = bool.and(v207,v209)
  branch v210 b71(v200,v202) b6(v200,v202)
block b71(v212:readbuf,v214:u64)
  v216:usize = int.cast(v214) {"mode":"wrap"}
  v217:u64 = buffer.load.u64.le(v212,v216)
  v218:u64 = const() {"value":2314885530818453536}
  v219:u64 = int.sub.wrap(v217,v218)
  v220:u64 = bit.or(v217,v219)
  v221:u64 = const() {"value":2459565876494606882}
  v222:u64 = const() {"value":6655295901103053916}
  v223:u64 = const() {"value":72340172838076673}
  v224:u64 = bit.xor(v217,v221)
  v225:u64 = bit.xor(v217,v222)
  v226:u64 = int.sub.wrap(v224,v223)
  v227:u64 = int.sub.wrap(v225,v223)
  v228:u64 = bit.or(v226,v227)
  v229:u64 = bit.or(v220,v228)
  v230:u64 = const() {"value":9259542123273814144}
  v231:u64 = bit.and(v229,v230)
  v232:u64 = const() {"value":0}
  v233:bool = compare.eq(v231,v232)
  v234:u64 = const() {"value":8}
  v235:u64 = int.add.wrap(v214,v234)
  branch v233 b5(v212,v235) b6(v212,v214)
block b6(v28:readbuf,v29:u64)
  v32:u64 = call(v28,v29) {"function":"f6"}
  v33:u64 = const() {"value":4294967295}
  v34:u64 = bit.and(v32,v33)
  v35:u64 = const() {"value":1114113}
  v36:bool = compare.eq(v34,v35)
  branch v36 b8(v28) b9(v28,v32,v34)
block b7(v30:readbuf)
  v58:u64 = const() {"value":18446744073709551615}
  ret(v58)
block b8(v37:readbuf)
  v45:u64 = const() {"value":18446744073709551615}
  ret(v45)
block b9(v41:readbuf,v43:u64,v44:u64)
  v46:u64 = const() {"value":32}
  v47:u64 = int.shr.checked(v43,v46)
  v48:u64 = const() {"value":1114112}
  v49:bool = compare.eq(v44,v48)
  branch v49 b10(v41,v47) b5(v41,v47)
block b10(v50:readbuf,v51:u64)
  ret(v51)
end
fn f28(v0:readbuf,v1:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:u64)
  v2:usize = int.cast(v1) {"mode":"wrap"}
  v3:u8 = buffer.load(v0,v2)
  v4:u64 = int.cast(v3) {"mode":"wrap"}
  v5:u64 = const() {"value":34}
  v6:bool = compare.eq(v4,v5)
  branch v6 b1(v0,v1) b2(v0,v1,v4)
block b1(v7:readbuf,v8:u64)
  v13:u64 = const() {"value":1}
  v14:u64 = int.add.wrap(v8,v13)
  jump b3(v7,v14)
block b2(v10:readbuf,v11:u64,v12:u64)
  v47:u64 = const() {"value":91}
  v48:bool = compare.eq(v12,v47)
  v49:u64 = const() {"value":123}
  v50:bool = compare.eq(v12,v49)
  v51:bool = bool.or(v48,v50)
  branch v51 b8(v10,v11) b16(v10,v11)
block b3(v15:readbuf,v16:u64)
  v18:usize = buffer.len(v15)
  v19:u64 = int.cast(v18) {"mode":"wrap"}
  v20:bool = compare.lt(v16,v19)
  branch v20 b70(v15,v16,v19) b5(v15,v16)
block b70(v200:readbuf,v202:u64,v204:u64)
  v205:u64 = int.sub.wrap(v204,v202)
  v206:u64 = const() {"value":8}
  v207:bool = compare.ge(v205,v206)
  v208:u64 = const() {"value":4294967287}
  v209:bool = compare.le(v202,v208)
  v210:bool = bool.and(v207,v209)
  branch v210 b71(v200,v202) b4(v200,v202)
block b71(v212:readbuf,v214:u64)
  v216:usize = int.cast(v214) {"mode":"wrap"}
  v217:u64 = buffer.load.u64.le(v212,v216)
  v218:u64 = const() {"value":2314885530818453536}
  v219:u64 = int.sub.wrap(v217,v218)
  v220:u64 = bit.or(v217,v219)
  v221:u64 = const() {"value":2459565876494606882}
  v222:u64 = const() {"value":6655295901103053916}
  v223:u64 = const() {"value":72340172838076673}
  v224:u64 = bit.xor(v217,v221)
  v225:u64 = bit.xor(v217,v222)
  v226:u64 = int.sub.wrap(v224,v223)
  v227:u64 = int.sub.wrap(v225,v223)
  v228:u64 = bit.or(v226,v227)
  v229:u64 = bit.or(v220,v228)
  v230:u64 = const() {"value":9259542123273814144}
  v231:u64 = bit.and(v229,v230)
  v232:u64 = const() {"value":0}
  v233:bool = compare.eq(v231,v232)
  v234:u64 = const() {"value":8}
  v235:u64 = int.add.wrap(v214,v234)
  branch v233 b3(v212,v235) b4(v212,v214)
block b4(v21:readbuf,v22:u64)
  v27:usize = int.cast(v22) {"mode":"wrap"}
  v28:u8 = buffer.load(v21,v27)
  v29:u64 = int.cast(v28) {"mode":"wrap"}
  v30:u64 = const() {"value":1}
  v31:u64 = int.add.wrap(v22,v30)
  v32:u64 = const() {"value":34}
  v33:bool = compare.eq(v29,v32)
  branch v33 b6(v21,v31) b7(v21,v31,v29)
block b5(v24:readbuf,v25:u64)
  ret(v25)
block b6(v34:readbuf,v35:u64)
  ret(v35)
block b7(v38:readbuf,v39:u64,v41:u64)
  v42:u64 = const() {"value":92}
  v43:bool = compare.eq(v41,v42)
  v44:u64 = const() {"value":1}
  v45:u64 = int.add.wrap(v39,v44)
  v46:u64 = select(v43,v45,v39)
  jump b3(v38,v46)
block b8(v52:readbuf,v53:u64)
  v58:u64 = const() {"value":1}
  v59:u64 = int.add.wrap(v53,v58)
  jump b10(v52,v59,v58)
block b10(v60:readbuf,v61:u64,v63:u64)
  v64:u64 = const() {"value":0}
  v65:bool = compare.ne(v63,v64)
  branch v65 b11(v60,v61,v63) b12(v60,v61)
block b11(v66:readbuf,v67:u64,v69:u64)
  v74:usize = int.cast(v67) {"mode":"wrap"}
  v75:u8 = buffer.load(v66,v74)
  v76:u64 = int.cast(v75) {"mode":"wrap"}
  v77:u64 = const() {"value":34}
  v78:bool = compare.eq(v76,v77)
  branch v78 b13(v66,v67,v69) b14(v66,v67,v69,v76)
block b12(v70:readbuf,v71:u64)
  ret(v71)
block b13(v79:readbuf,v80:u64,v82:u64)
  v89:u64 = call(v79,v80) {"function":"f28"}
  jump b10(v79,v89,v82)
block b14(v84:readbuf,v85:u64,v87:u64,v88:u64)
  v90:u64 = const() {"value":91}
  v91:bool = compare.eq(v88,v90)
  v92:u64 = const() {"value":123}
  v93:bool = compare.eq(v88,v92)
  v94:bool = bool.or(v91,v93)
  v95:u64 = const() {"value":1}
  v96:u64 = int.add.wrap(v87,v95)
  v97:u64 = select(v94,v96,v87)
  v98:u64 = const() {"value":93}
  v99:bool = compare.eq(v88,v98)
  v100:u64 = const() {"value":125}
  v101:bool = compare.eq(v88,v100)
  v102:bool = bool.or(v99,v101)
  v103:u64 = int.sub.wrap(v97,v95)
  v104:u64 = select(v102,v103,v97)
  v105:u64 = int.add.wrap(v85,v95)
  jump b10(v84,v105,v104)
block b16(v111:readbuf,v112:u64)
  v114:usize = buffer.len(v111)
  v115:u64 = int.cast(v114) {"mode":"wrap"}
  v116:bool = compare.lt(v112,v115)
  branch v116 b17(v111,v112) b18(v111,v112)
block b17(v117:readbuf,v118:u64)
  v123:usize = int.cast(v118) {"mode":"wrap"}
  v124:u8 = buffer.load(v117,v123)
  v125:u64 = int.cast(v124) {"mode":"wrap"}
  v126:u64 = const() {"value":32}
  v127:bool = compare.eq(v125,v126)
  v128:u64 = const() {"value":9}
  v129:bool = compare.eq(v125,v128)
  v130:bool = bool.or(v127,v129)
  v131:u64 = const() {"value":10}
  v132:bool = compare.eq(v125,v131)
  v133:bool = bool.or(v130,v132)
  v134:u64 = const() {"value":13}
  v135:bool = compare.eq(v125,v134)
  v136:bool = bool.or(v133,v135)
  v137:u64 = const() {"value":44}
  v138:bool = compare.eq(v125,v137)
  v139:bool = bool.or(v136,v138)
  v140:u64 = const() {"value":93}
  v141:bool = compare.eq(v125,v140)
  v142:bool = bool.or(v139,v141)
  v143:u64 = const() {"value":125}
  v144:bool = compare.eq(v125,v143)
  v145:bool = bool.or(v142,v144)
  branch v145 b19(v117,v118) b20(v117,v118)
block b18(v120:readbuf,v121:u64)
  ret(v121)
block b19(v146:readbuf,v147:u64)
  ret(v147)
block b20(v150:readbuf,v151:u64)
  v154:u64 = const() {"value":1}
  v155:u64 = int.add.wrap(v151,v154)
  jump b16(v150,v155)
end
fn f37(v0:readbuf,v1:mutbuf,v2:u64) -> (u64) effects(read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:u64)
  v3:usize = buffer.len(v0)
  v4:u64 = int.cast(v3) {"mode":"wrap"}
  v5:bool = compare.ge(v2,v4)
  branch v5 b2(v0,v1,v2,v5) b1(v0,v1,v2)
block b1(v6:readbuf,v7:mutbuf,v8:u64)
  v14:usize = int.cast(v8) {"mode":"wrap"}
  v15:u8 = buffer.load(v6,v14)
  v16:u64 = int.cast(v15) {"mode":"wrap"}
  v17:u64 = const() {"value":34}
  v18:bool = compare.ne(v16,v17)
  jump b2(v6,v7,v8,v18)
block b2(v10:readbuf,v11:mutbuf,v12:u64,v13:bool)
  branch v13 b3(v10,v11) b4(v10,v11,v12)
block b3(v19:readbuf,v20:mutbuf)
  v25:u64 = const() {"value":0}
  ret(v25)
block b4(v22:readbuf,v23:mutbuf,v24:u64)
  v26:u64 = const() {"value":1}
  v27:u64 = int.add.wrap(v24,v26)
  v28:u64 = const() {"value":0}
  jump b5(v22,v23,v27,v28)
block b5(v29:readbuf,v30:mutbuf,v31:u64,v32:u64)
  v33:usize = buffer.len(v29)
  v34:u64 = int.cast(v33) {"mode":"wrap"}
  v35:bool = compare.lt(v31,v34)
  branch v35 b70(v29,v30,v31,v32,v34) b7(v29,v30)
block b70(v200:readbuf,v201:mutbuf,v202:u64,v203:u64,v204:u64)
  v205:u64 = int.sub.wrap(v204,v202)
  v206:u64 = const() {"value":8}
  v207:bool = compare.ge(v205,v206)
  v208:u64 = const() {"value":4294967287}
  v209:bool = compare.le(v202,v208)
  v210:bool = bool.and(v207,v209)
  v240:u64 = const() {"value":88}
  v241:bool = compare.le(v203,v240)
  v242:usize = buffer.len(v201)
  v243:usize = const() {"value":22096}
  v244:bool = compare.ge(v242,v243)
  v245:bool = bool.and(v241,v244)
  v246:bool = bool.and(v210,v245)
  branch v246 b71(v200,v201,v202,v203) b6(v200,v201,v202,v203)
block b71(v212:readbuf,v213:mutbuf,v214:u64,v215:u64)
  v216:usize = int.cast(v214) {"mode":"wrap"}
  v217:u64 = buffer.load.u64.le(v212,v216)
  v218:u64 = const() {"value":2314885530818453536}
  v219:u64 = int.sub.wrap(v217,v218)
  v220:u64 = bit.or(v217,v219)
  v221:u64 = const() {"value":2459565876494606882}
  v222:u64 = const() {"value":6655295901103053916}
  v223:u64 = const() {"value":72340172838076673}
  v224:u64 = bit.xor(v217,v221)
  v225:u64 = bit.xor(v217,v222)
  v226:u64 = int.sub.wrap(v224,v223)
  v227:u64 = int.sub.wrap(v225,v223)
  v228:u64 = bit.or(v226,v227)
  v229:u64 = bit.or(v220,v228)
  v230:u64 = const() {"value":9259542123273814144}
  v231:u64 = bit.and(v229,v230)
  v232:u64 = const() {"value":0}
  v233:bool = compare.eq(v231,v232)
  v234:u64 = const() {"value":8}
  v235:u64 = int.add.wrap(v214,v234)
  branch v233 b72(v212,v213,v235,v215,v217) b6(v212,v213,v214,v215)
block b72(v250:readbuf,v251:mutbuf,v252:u64,v253:u64,v254:u64)
  v255:u64 = const() {"value":22000}
  v256:u64 = int.add.wrap(v255,v253)
  v257:usize = int.cast(v256) {"mode":"wrap"}
  _ = buffer.store.u64.le(v251,v257,v254)
  v258:u64 = const() {"value":8}
  v259:u64 = int.add.wrap(v253,v258)
  jump b5(v250,v251,v252,v259)
block b6(v36:readbuf,v37:mutbuf,v38:u64,v39:u64)
  v44:u64 = call(v36,v38) {"function":"f6"}
  v45:u64 = const() {"value":4294967295}
  v46:u64 = bit.and(v44,v45)
  v47:u64 = const() {"value":32}
  v48:u64 = int.shr.checked(v44,v47)
  v49:u64 = const() {"value":1114112}
  v50:bool = compare.eq(v46,v49)
  branch v50 b8(v36,v37,v39) b9(v36,v37,v48,v39,v46)
block b7(v40:readbuf,v41:mutbuf)
  v88:u64 = const() {"value":0}
  ret(v88)
block b8(v51:readbuf,v52:mutbuf,v54:u64)
  v63:u64 = call(v52,v54) {"function":"f52"}
  ret(v63)
block b9(v57:readbuf,v58:mutbuf,v59:u64,v60:u64,v62:u64)
  v64:u64 = const() {"value":128}
  v65:bool = compare.ge(v62,v64)
  v66:u64 = const() {"value":96}
  v67:bool = compare.ge(v60,v66)
  v68:bool = bool.or(v65,v67)
  branch v68 b10(v57,v58) b11(v57,v58,v59,v60,v62)
block b10(v69:readbuf,v70:mutbuf)
  v81:u64 = const() {"value":0}
  ret(v81)
block b11(v75:readbuf,v76:mutbuf,v77:u64,v78:u64,v80:u64)
  v82:u64 = const() {"value":22000}
  v83:u64 = int.add.wrap(v82,v78)
  v84:usize = int.cast(v83) {"mode":"wrap"}
  v85:u8 = int.cast(v80) {"mode":"wrap"}
  _ = buffer.store(v76,v84,v85)
  v86:u64 = const() {"value":1}
  v87:u64 = int.add.wrap(v78,v86)
  jump b5(v75,v76,v77,v87)
end
