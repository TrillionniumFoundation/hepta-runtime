hia-asm.v2 hepta.hia.program.v9 protocol_before_adopt
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# Overlay for the pinned protocol_transcript.hepta. Merge by function number.
# Phase 24 advances to the measured and cost pages, skipping all mutations.
# After a checked slot read, f88 may emit one exact private adoption proposal.
# f1 through f5 project exact spans from schema-checked compact JSON.
# f6 through f10 check both encodings, IDs, routing and the two handshakes.
# f11 through f14 check continuity and dispatch the script semantics.
# Later functions check the phases. f3 compares literals as LE words.
# HIAPRE01 controls a private preflight. HIADOC01 still produces the original measurement receipt.
fn f0(data:readbuf,out:mutbuf,work:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(*)
  extent1:usize = buffer.len(data)
  as2:u64 = int.cast(extent1) {"mode":"wrap"}
  n3:u64 = const 8
  ge4:bool = compare.ge(as2,n3)
  extent5:usize = buffer.len(data)
  as6:u64 = int.cast(extent5) {"mode":"wrap"}
  n7:u64 = const 16777216
  le8:bool = compare.le(as6,n7)
  extent9:usize = buffer.len(out)
  as10:u64 = int.cast(extent9) {"mode":"wrap"}
  n11:u64 = const 24
  ge12:bool = compare.ge(as10,n11)
  extent13:usize = buffer.len(work)
  as14:u64 = int.cast(extent13) {"mode":"wrap"}
  n15:u64 = const 512
  ge16:bool = compare.ge(as14,n15)
  both17:bool = bool.and(ge4,le8)
  both18:bool = bool.and(both17,ge12)
  both19:bool = bool.and(both18,ge16)
  branch both19 ok1(data,out,work) refuse()
block ok1(data20:readbuf,out21:mutbuf,work22:mutbuf)
  n23:usize = const 0
  word24:u64 = buffer.load.u64.le(data20,n23)
  n25:u64 = const 3544406914467187016
  eq26:bool = compare.eq(word24,n25)
  branch eq26 evidence(data20,out21,work22) protocol(data20,out21,work22)
block evidence(data27:readbuf,out28:mutbuf,work29:mutbuf)
  call30:u64 = call(data27,out28,work29) {"function":"f75"}
  as31:u32 = int.cast(call30) {"mode":"wrap"}
  ret(as31)
block protocol(data32:readbuf,out33:mutbuf,work34:mutbuf)
  n35:usize = const 0
  word36:u64 = buffer.load.u64.le(data32,n35)
  n37:u64 = const 3544409126576671048
  eq38:bool = compare.eq(word36,n37)
  extent39:usize = buffer.len(data32)
  as40:u64 = int.cast(extent39) {"mode":"wrap"}
  n41:u64 = const 96
  ge42:bool = compare.ge(as40,n41)
  extent43:usize = buffer.len(out33)
  as44:u64 = int.cast(extent43) {"mode":"wrap"}
  n45:u64 = const 32
  ge46:bool = compare.ge(as44,n45)
  both47:bool = bool.and(eq38,ge42)
  both48:bool = bool.and(both47,ge46)
  branch both48 ok2(data32,out33,work34) refuse()
block ok2(data49:readbuf,out50:mutbuf,work51:mutbuf)
  n52:usize = const 0
  n53:usize = const 512
  n54:u8 = const 0
  _ = buffer.fill_range(work51,n52,n53,n54)
  call55:u64 = call(data49,work51) {"function":"f87"}
  n56:u64 = const 0
  gt57:bool = compare.gt(call55,n56)
  n58:u64 = const 1
  n59:u64 = const 1
  branch gt57 loop(data49,out50,work51,call55,n58,n59) refuse()
block loop(data60:readbuf,out61:mutbuf,work62:mutbuf,offset63:u64,seq64:u64,phase65:u64)
  extent66:usize = buffer.len(data60)
  as67:u64 = int.cast(extent66) {"mode":"wrap"}
  eq68:bool = compare.eq(offset63,as67)
  branch eq68 sealed(data60,out61,work62,offset63,seq64,phase65) pending(data60,out61,work62,offset63,seq64,phase65)
block pending(data69:readbuf,out70:mutbuf,work71:mutbuf,offset72:u64,seq73:u64,phase74:u64)
  n75:usize = const 496
  _ = buffer.store.u64.le(work71,n75,seq73)
  n76:usize = const 504
  _ = buffer.store.u64.le(work71,n76,phase74)
  n77:u64 = const 160
  add78:u64 = int.add.wrap(offset72,n77)
  extent79:usize = buffer.len(data69)
  as80:u64 = int.cast(extent79) {"mode":"wrap"}
  le81:bool = compare.le(add78,as80)
  n82:u64 = const 99
  le83:bool = compare.le(seq73,n82)
  n84:u64 = const 30
  le85:bool = compare.le(phase74,n84)
  both86:bool = bool.and(le81,le83)
  both87:bool = bool.and(both86,le85)
  branch both87 ok3(data69,out70,work71,offset72,seq73,phase74) refuse()
block ok3(data88:readbuf,out89:mutbuf,work90:mutbuf,offset91:u64,seq92:u64,phase93:u64)
  n94:u64 = const 0
  add95:u64 = int.add.wrap(offset91,n94)
  as96:usize = int.cast(add95) {"mode":"wrap"}
  word97:u64 = buffer.load.u64.le(data88,as96)
  n98:u64 = const 8
  add99:u64 = int.add.wrap(offset91,n98)
  as100:usize = int.cast(add99) {"mode":"wrap"}
  word101:u64 = buffer.load.u64.le(data88,as100)
  n102:u64 = const 16
  add103:u64 = int.add.wrap(offset91,n102)
  as104:usize = int.cast(add103) {"mode":"wrap"}
  word105:u64 = buffer.load.u64.le(data88,as104)
  n106:u64 = const 24
  add107:u64 = int.add.wrap(offset91,n106)
  as108:usize = int.cast(add107) {"mode":"wrap"}
  word109:u64 = buffer.load.u64.le(data88,as108)
  n110:u64 = const 16777216
  le111:bool = compare.le(word97,n110)
  n112:u64 = const 16777216
  le113:bool = compare.le(word101,n112)
  n114:u64 = const 16777216
  le115:bool = compare.le(word105,n114)
  n116:u64 = const 16777216
  le117:bool = compare.le(word109,n116)
  both118:bool = bool.and(le111,le113)
  both119:bool = bool.and(both118,le115)
  both120:bool = bool.and(both119,le117)
  branch both120 ok4(data88,out89,work90,offset91,seq92,phase93) refuse()
block ok4(data121:readbuf,out122:mutbuf,work123:mutbuf,offset124:u64,seq125:u64,phase126:u64)
  n127:u64 = const 160
  add128:u64 = int.add.wrap(offset124,n127)
  n129:u64 = const 0
  add130:u64 = int.add.wrap(offset124,n129)
  as131:usize = int.cast(add130) {"mode":"wrap"}
  word132:u64 = buffer.load.u64.le(data121,as131)
  add133:u64 = int.add.wrap(add128,word132)
  n134:u64 = const 8
  add135:u64 = int.add.wrap(offset124,n134)
  as136:usize = int.cast(add135) {"mode":"wrap"}
  word137:u64 = buffer.load.u64.le(data121,as136)
  add138:u64 = int.add.wrap(add133,word137)
  n139:u64 = const 16
  add140:u64 = int.add.wrap(offset124,n139)
  as141:usize = int.cast(add140) {"mode":"wrap"}
  word142:u64 = buffer.load.u64.le(data121,as141)
  add143:u64 = int.add.wrap(add138,word142)
  n144:u64 = const 24
  add145:u64 = int.add.wrap(offset124,n144)
  as146:usize = int.cast(add145) {"mode":"wrap"}
  word147:u64 = buffer.load.u64.le(data121,as146)
  add148:u64 = int.add.wrap(add143,word147)
  extent149:usize = buffer.len(data121)
  as150:u64 = int.cast(extent149) {"mode":"wrap"}
  le151:bool = compare.le(add148,as150)
  branch le151 record(data121,out122,work123,offset124,seq125,phase126,add148) refuse()
block record(data152:readbuf,out153:mutbuf,work154:mutbuf,offset155:u64,seq156:u64,phase157:u64,next158:u64)
  call159:u64 = call(data152,work154,offset155,seq156,phase157) {"function":"f11"}
  n160:u64 = const 0
  gt161:bool = compare.gt(call159,n160)
  n162:u64 = const 1
  add163:u64 = int.add.wrap(seq156,n162)
  branch gt161 loop(data152,out153,work154,next158,add163,call159) refuse()
block sealed(data164:readbuf,out165:mutbuf,work166:mutbuf,offset167:u64,seq168:u64,phase169:u64)
  n170:u64 = const 31
  eq171:bool = compare.eq(phase169,n170)
  branch eq171 ok5(data164,out165,work166,offset167,seq168,phase169) refuse()
block ok5(data172:readbuf,out173:mutbuf,work174:mutbuf,offset175:u64,seq176:u64,phase177:u64)
  call178:u64 = call(data172,out173,work174) {"function":"f88"}
  as179:u32 = int.cast(call178) {"mode":"wrap"}
  ret(as179)
block refuse()
  n180:u32 = const 0
  ret(n180)
end
# Phase 14 - Second frozen context
fn f27(data:readbuf,work:mutbuf,args:u64,result:u64) -> (u64) effects(read,write,trap) entry(start)
block start(*)
  n1:u64 = const 58
  call2:u64 = call(data,args,n1) {"function":"f2"}
  n3:u64 = const 59
  call4:u64 = call(data,call2,n3) {"function":"f2"}
# Match newCost from scratch byte 64
  n5:usize = const 64
  word6:u64 = buffer.load.u64.le(work,n5)
  call7:u64 = call(data,word6,call4) {"function":"f5"}
  n8:u64 = const 0
  gt9:bool = compare.gt(call7,n8)
  n10:u64 = const 60
  call11:u64 = call(data,args,n10) {"function":"f2"}
# Match newWorkload from scratch byte 72
  n12:usize = const 72
  word13:u64 = buffer.load.u64.le(work,n12)
  call14:u64 = call(data,word13,call11) {"function":"f5"}
  n15:u64 = const 0
  gt16:bool = compare.gt(call14,n15)
  n17:u64 = const 61
  call18:u64 = call(data,args,n17) {"function":"f2"}
# Match newObjective from scratch byte 80
  n19:usize = const 80
  word20:u64 = buffer.load.u64.le(work,n19)
  call21:u64 = call(data,word20,call18) {"function":"f5"}
  n22:u64 = const 0
  gt23:bool = compare.gt(call21,n22)
  n24:u64 = const 62
  call25:u64 = call(data,args,n24) {"function":"f2"}
# Match baseline from scratch byte 56
  n26:usize = const 56
  word27:u64 = buffer.load.u64.le(work,n26)
  call28:u64 = call(data,word27,call25) {"function":"f5"}
  n29:u64 = const 0
  gt30:bool = compare.gt(call28,n29)
  n31:u64 = const 63
  call32:u64 = call(data,result,n31) {"function":"f2"}
# Remember context at scratch byte 88
  n33:u64 = const 0
  gt34:bool = compare.gt(call32,n33)
  n35:usize = const 88
  _ = buffer.store.u64.le(work,n35,call32)
  n36:u64 = const 64
  call37:u64 = call(data,result,n36) {"function":"f2"}
# Require false
  n38:u64 = const 53
  call39:u64 = call(data,call37,n38) {"function":"f12"}
  n40:u64 = const 0
  gt41:bool = compare.gt(call39,n40)
  n42:u64 = const 65
  call43:u64 = call(data,result,n42) {"function":"f2"}
# Require false
  n44:u64 = const 53
  call45:u64 = call(data,call43,n44) {"function":"f12"}
  n46:u64 = const 0
  gt47:bool = compare.gt(call45,n46)
  n48:usize = const 40
  word49:u64 = buffer.load.u64.le(work,n48)
  n50:u64 = const 63
  call51:u64 = call(data,result,n50) {"function":"f2"}
  call52:u64 = call(data,word49,call51) {"function":"f5"}
  n53:u64 = const 0
  eq54:bool = compare.eq(call52,n53)
  n55:usize = const 360
  word56:u64 = buffer.load.u64.le(work,n55)
  call57:u64 = call(data,word56,args) {"function":"f5"}
  n58:u64 = const 0
  gt59:bool = compare.gt(call57,n58)
  both60:bool = bool.and(gt9,gt16)
  both61:bool = bool.and(both60,gt23)
  both62:bool = bool.and(both61,gt30)
  both63:bool = bool.and(both62,gt34)
  both64:bool = bool.and(both63,gt41)
  both65:bool = bool.and(both64,gt47)
  both66:bool = bool.and(both65,eq54)
  both67:bool = bool.and(both66,gt59)
  n68:u64 = const 15
  n69:u64 = const 0
  pick70:u64 = select(both67,n68,n69)
  ret(pick70)
end
# Phase 24 - Exhaustive evaluation
fn f37(data:readbuf,work:mutbuf,args:u64,result:u64) -> (u64) effects(read,write,trap) entry(start)
block start(*)
  n1:u64 = const 63
  call2:u64 = call(data,args,n1) {"function":"f2"}
# Match context from scratch byte 88
  n3:usize = const 88
  word4:u64 = buffer.load.u64.le(work,n3)
  call5:u64 = call(data,word4,call2) {"function":"f5"}
  n6:u64 = const 0
  gt7:bool = compare.gt(call5,n6)
  n8:u64 = const 99
  call9:u64 = call(data,args,n8) {"function":"f2"}
# Match baselineImage from scratch byte 136
  n10:usize = const 136
  word11:u64 = buffer.load.u64.le(work,n10)
  call12:u64 = call(data,word11,call9) {"function":"f5"}
  n13:u64 = const 0
  gt14:bool = compare.gt(call12,n13)
  n15:u64 = const 99
  call16:u64 = call(data,result,n15) {"function":"f2"}
# Match baselineImage from scratch byte 136
  n17:usize = const 136
  word18:u64 = buffer.load.u64.le(work,n17)
  call19:u64 = call(data,word18,call16) {"function":"f5"}
  n20:u64 = const 0
  gt21:bool = compare.gt(call19,n20)
  n22:u64 = const 100
  call23:u64 = call(data,args,n22) {"function":"f2"}
# Match rewriteImage from scratch byte 152
  n24:usize = const 152
  word25:u64 = buffer.load.u64.le(work,n24)
  call26:u64 = call(data,word25,call23) {"function":"f5"}
  n27:u64 = const 0
  gt28:bool = compare.gt(call26,n27)
  n29:u64 = const 100
  call30:u64 = call(data,result,n29) {"function":"f2"}
# Match rewriteImage from scratch byte 152
  n31:usize = const 152
  word32:u64 = buffer.load.u64.le(work,n31)
  call33:u64 = call(data,word32,call30) {"function":"f5"}
  n34:u64 = const 0
  gt35:bool = compare.gt(call33,n34)
  n36:u64 = const 96
  call37:u64 = call(data,args,n36) {"function":"f2"}
# Match rewriteBuild from scratch byte 160
  n38:usize = const 160
  word39:u64 = buffer.load.u64.le(work,n38)
  call40:u64 = call(data,word39,call37) {"function":"f5"}
  n41:u64 = const 0
  gt42:bool = compare.gt(call40,n41)
  n43:u64 = const 90
  call44:u64 = call(data,args,n43) {"function":"f2"}
  n45:u64 = const 0
  call46:u64 = call(data,call44,n45) {"function":"f4"}
# Match rewriteProof from scratch byte 128
  n47:usize = const 128
  word48:u64 = buffer.load.u64.le(work,n47)
  call49:u64 = call(data,word48,call46) {"function":"f5"}
  n50:u64 = const 0
  gt51:bool = compare.gt(call49,n50)
  n52:u64 = const 1
  call53:u64 = call(data,call44,n52) {"function":"f4"}
# Match encodingProof from scratch byte 168
  n54:usize = const 168
  word55:u64 = buffer.load.u64.le(work,n54)
  call56:u64 = call(data,word55,call53) {"function":"f5"}
  n57:u64 = const 0
  gt58:bool = compare.gt(call56,n57)
  n59:u64 = const 1
  call60:u64 = call(data,call44,n59) {"function":"f4"}
  n61:u64 = const 0
  gt62:bool = compare.gt(call60,n61)
  call63:u64 = call(data,call60) {"function":"f1"}
  n64:u64 = const 1
  add65:u64 = int.add.wrap(call63,n64)
  call66:u64 = call(data,call44) {"function":"f1"}
  eq67:bool = compare.eq(add65,call66)
  both68:bool = bool.and(gt62,eq67)
  n69:u64 = const 101
  call70:u64 = call(data,result,n69) {"function":"f2"}
# Remember evaluation at scratch byte 176
  n71:u64 = const 0
  gt72:bool = compare.gt(call70,n71)
  n73:usize = const 176
  _ = buffer.store.u64.le(work,n73,call70)
  n74:u64 = const 49
  call75:u64 = call(data,call70,n74) {"function":"f2"}
  n76:u64 = const 50
  call77:u64 = call(data,call70,n76) {"function":"f2"}
  n78:u64 = const 0
  gt79:bool = compare.gt(call77,n78)
  n80:u64 = const 51
  call81:u64 = call(data,call70,n80) {"function":"f2"}
  n82:u64 = const 0
  gt83:bool = compare.gt(call81,n82)
  n84:u64 = const 0
  gt85:bool = compare.gt(call75,n84)
  call86:u64 = call(data,call75) {"function":"f1"}
  n87:u64 = const 66
  add88:u64 = int.add.wrap(call75,n87)
  eq89:bool = compare.eq(call86,add88)
  both90:bool = bool.and(gt79,gt83)
  both91:bool = bool.and(both90,gt85)
  both92:bool = bool.and(both91,eq89)
  n93:u64 = const 102
  call94:u64 = call(data,result,n93) {"function":"f2"}
# Remember measurements at scratch byte 184
  n95:u64 = const 0
  gt96:bool = compare.gt(call94,n95)
  n97:usize = const 184
  _ = buffer.store.u64.le(work,n97,call94)
  n98:u64 = const 49
  call99:u64 = call(data,call94,n98) {"function":"f2"}
  n100:u64 = const 50
  call101:u64 = call(data,call94,n100) {"function":"f2"}
  n102:u64 = const 0
  gt103:bool = compare.gt(call101,n102)
  n104:u64 = const 51
  call105:u64 = call(data,call94,n104) {"function":"f2"}
  n106:u64 = const 0
  gt107:bool = compare.gt(call105,n106)
  n108:u64 = const 0
  gt109:bool = compare.gt(call99,n108)
  call110:u64 = call(data,call99) {"function":"f1"}
  n111:u64 = const 66
  add112:u64 = int.add.wrap(call99,n111)
  eq113:bool = compare.eq(call110,add112)
  both114:bool = bool.and(gt103,gt107)
  both115:bool = bool.and(both114,gt109)
  both116:bool = bool.and(both115,eq113)
  n117:u64 = const 103
  call118:u64 = call(data,result,n117) {"function":"f2"}
# Remember ledger at scratch byte 192
  n119:u64 = const 0
  gt120:bool = compare.gt(call118,n119)
  n121:usize = const 192
  _ = buffer.store.u64.le(work,n121,call118)
  n122:u64 = const 49
  call123:u64 = call(data,call118,n122) {"function":"f2"}
  n124:u64 = const 50
  call125:u64 = call(data,call118,n124) {"function":"f2"}
  n126:u64 = const 0
  gt127:bool = compare.gt(call125,n126)
  n128:u64 = const 51
  call129:u64 = call(data,call118,n128) {"function":"f2"}
  n130:u64 = const 0
  gt131:bool = compare.gt(call129,n130)
  n132:u64 = const 0
  gt133:bool = compare.gt(call123,n132)
  call134:u64 = call(data,call123) {"function":"f1"}
  n135:u64 = const 66
  add136:u64 = int.add.wrap(call123,n135)
  eq137:bool = compare.eq(call134,add136)
  both138:bool = bool.and(gt127,gt131)
  both139:bool = bool.and(both138,gt133)
  both140:bool = bool.and(both139,eq137)
  n141:u64 = const 104
  call142:u64 = call(data,result,n141) {"function":"f2"}
# Require true
  n143:u64 = const 72
  call144:u64 = call(data,call142,n143) {"function":"f12"}
  n145:u64 = const 0
  gt146:bool = compare.gt(call144,n145)
  n147:u64 = const 105
  call148:u64 = call(data,result,n147) {"function":"f2"}
# Require true
  n149:u64 = const 72
  call150:u64 = call(data,call148,n149) {"function":"f12"}
  n151:u64 = const 0
  gt152:bool = compare.gt(call150,n151)
  n153:u64 = const 106
  call154:u64 = call(data,result,n153) {"function":"f2"}
# Require true
  n155:u64 = const 72
  call156:u64 = call(data,call154,n155) {"function":"f12"}
  n157:u64 = const 0
  gt158:bool = compare.gt(call156,n157)
  n159:u64 = const 107
  call160:u64 = call(data,result,n159) {"function":"f2"}
# Require "improved"
  n161:u64 = const 108
  call162:u64 = call(data,call160,n161) {"function":"f12"}
  n163:u64 = const 0
  gt164:bool = compare.gt(call162,n163)
  n165:u64 = const 74
  call166:u64 = call(data,result,n165) {"function":"f2"}
# Require false
  n167:u64 = const 53
  call168:u64 = call(data,call166,n167) {"function":"f12"}
  n169:u64 = const 0
  gt170:bool = compare.gt(call168,n169)
  n171:usize = const 352
  word172:u64 = buffer.load.u64.le(work,n171)
  call173:u64 = call(data,word172,args) {"function":"f5"}
  n174:u64 = const 0
  gt175:bool = compare.gt(call173,n174)
  both176:bool = bool.and(gt7,gt14)
  both177:bool = bool.and(both176,gt21)
  both178:bool = bool.and(both177,gt28)
  both179:bool = bool.and(both178,gt35)
  both180:bool = bool.and(both179,gt42)
  both181:bool = bool.and(both180,gt51)
  both182:bool = bool.and(both181,gt58)
  both183:bool = bool.and(both182,both68)
  both184:bool = bool.and(both183,gt72)
  both185:bool = bool.and(both184,both92)
  both186:bool = bool.and(both185,gt96)
  both187:bool = bool.and(both186,both116)
  both188:bool = bool.and(both187,gt120)
  both189:bool = bool.and(both188,both140)
  both190:bool = bool.and(both189,gt146)
  both191:bool = bool.and(both190,gt152)
  both192:bool = bool.and(both191,gt158)
  both193:bool = bool.and(both192,gt164)
  both194:bool = bool.and(both193,gt170)
  both195:bool = bool.and(both194,gt175)
  n196:u64 = const 28
  n197:u64 = const 0
  pick198:u64 = select(both195,n196,n197)
  ret(pick198)
end
# Phase 30 binds the proposed CAS to an empty or restored baseline slot and the same evidence.
fn f43(data:readbuf,work:mutbuf,args:u64,result:u64) -> (u64) effects(read,write,trap) entry(start)
block start(*)
  n1:usize = const 376
  word2:u64 = buffer.load.u64.le(work,n1)
  n3:u64 = const 118
  call4:u64 = call(data,result,n3) {"function":"f2"}
  n5:u64 = const 111
  call6:u64 = call(data,word2,n5) {"function":"f2"}
  n7:u64 = const 133
  call8:u64 = call(data,result,n7) {"function":"f2"}
  n9:u64 = const 53
  call10:u64 = call(data,call8,n9) {"function":"f12"}
  n11:u64 = const 0
  gt12:bool = compare.gt(call10,n11)
  n13:u64 = const 133
  call14:u64 = call(data,result,n13) {"function":"f2"}
  n15:u64 = const 72
  call16:u64 = call(data,call14,n15) {"function":"f12"}
  n17:u64 = const 0
  gt18:bool = compare.gt(call16,n17)
  n19:u64 = const 114
  call20:u64 = call(data,call4,n19) {"function":"f2"}
  n21:u64 = const 113
  call22:u64 = call(data,call20,n21) {"function":"f12"}
  n23:u64 = const 0
  gt24:bool = compare.gt(call22,n23)
  n25:u64 = const 116
  call26:u64 = call(data,result,n25) {"function":"f2"}
  n27:u64 = const 45
  call28:u64 = call(data,call26,n27) {"function":"f12"}
  n29:u64 = const 0
  gt30:bool = compare.gt(call28,n29)
  n31:u64 = const 63
  call32:u64 = call(data,result,n31) {"function":"f2"}
  n33:u64 = const 45
  call34:u64 = call(data,call32,n33) {"function":"f12"}
  n35:u64 = const 0
  gt36:bool = compare.gt(call34,n35)
  both37:bool = bool.and(gt12,gt24)
  both38:bool = bool.and(both37,gt30)
  both39:bool = bool.and(both38,gt36)
  n40:u64 = const 114
  call41:u64 = call(data,call4,n40) {"function":"f2"}
  n42:u64 = const 130
  call43:u64 = call(data,call41,n42) {"function":"f12"}
  n44:u64 = const 0
  gt45:bool = compare.gt(call43,n44)
  n46:u64 = const 116
  call47:u64 = call(data,result,n46) {"function":"f2"}
  n48:usize = const 136
  word49:u64 = buffer.load.u64.le(work,n48)
  call50:u64 = call(data,call47,word49) {"function":"f5"}
  n51:u64 = const 0
  gt52:bool = compare.gt(call50,n51)
  n53:u64 = const 63
  call54:u64 = call(data,result,n53) {"function":"f2"}
  n55:usize = const 88
  word56:u64 = buffer.load.u64.le(work,n55)
  n57:u64 = const 50
  call58:u64 = call(data,word56,n57) {"function":"f2"}
  call59:u64 = call(data,call54,call58) {"function":"f5"}
  n60:u64 = const 0
  gt61:bool = compare.gt(call59,n60)
  both62:bool = bool.and(gt18,gt45)
  both63:bool = bool.and(both62,gt52)
  both64:bool = bool.and(both63,gt61)
  either65:bool = bool.or(both39,both64)
  n66:u64 = const 112
  call67:u64 = call(data,call4,n66) {"function":"f2"}
  n68:u64 = const 113
  call69:u64 = call(data,call67,n68) {"function":"f12"}
  n70:u64 = const 0
  gt71:bool = compare.gt(call69,n70)
  call72:u64 = call(data,call6,call4) {"function":"f5"}
  n73:u64 = const 0
  gt74:bool = compare.gt(call72,n73)
  n75:u64 = const 36
  call76:u64 = call(data,args,n75) {"function":"f2"}
  n77:u64 = const 37
  call78:u64 = call(data,call76,n77) {"function":"f12"}
  n79:u64 = const 0
  gt80:bool = compare.gt(call78,n79)
  n81:u64 = const 109
  call82:u64 = call(data,args,n81) {"function":"f2"}
  n83:u64 = const 110
  call84:u64 = call(data,call82,n83) {"function":"f12"}
  n85:u64 = const 0
  gt86:bool = compare.gt(call84,n85)
  n87:u64 = const 36
  call88:u64 = call(data,result,n87) {"function":"f2"}
  n89:u64 = const 37
  call90:u64 = call(data,call88,n89) {"function":"f12"}
  n91:u64 = const 0
  gt92:bool = compare.gt(call90,n91)
  n93:u64 = const 109
  call94:u64 = call(data,result,n93) {"function":"f2"}
  n95:u64 = const 110
  call96:u64 = call(data,call94,n95) {"function":"f12"}
  n97:u64 = const 0
  gt98:bool = compare.gt(call96,n97)
  n99:u64 = const 36
  call100:u64 = call(data,word2,n99) {"function":"f2"}
  n101:u64 = const 37
  call102:u64 = call(data,call100,n101) {"function":"f12"}
  n103:u64 = const 0
  gt104:bool = compare.gt(call102,n103)
  n105:u64 = const 109
  call106:u64 = call(data,word2,n105) {"function":"f2"}
  n107:u64 = const 110
  call108:u64 = call(data,call106,n107) {"function":"f12"}
  n109:u64 = const 0
  gt110:bool = compare.gt(call108,n109)
  n111:u64 = const 115
  call112:u64 = call(data,args,n111) {"function":"f2"}
  n113:u64 = const 115
  call114:u64 = call(data,result,n113) {"function":"f2"}
  call115:u64 = call(data,call112,call114) {"function":"f5"}
  n116:u64 = const 0
  gt117:bool = compare.gt(call115,n116)
  n118:u64 = const 134
  call119:u64 = call(data,result,n118) {"function":"f2"}
  n120:u64 = const 135
  call121:u64 = call(data,call119,n120) {"function":"f12"}
  n122:u64 = const 0
  gt123:bool = compare.gt(call121,n122)
  n124:u64 = const 136
  call125:u64 = call(data,result,n124) {"function":"f2"}
  n126:u64 = const 53
  call127:u64 = call(data,call125,n126) {"function":"f12"}
  n128:u64 = const 0
  gt129:bool = compare.gt(call127,n128)
  n130:u64 = const 137
  call131:u64 = call(data,result,n130) {"function":"f2"}
  n132:u64 = const 54
  call133:u64 = call(data,call131,n132) {"function":"f2"}
  n134:u64 = const 53
  call135:u64 = call(data,call133,n134) {"function":"f12"}
  n136:u64 = const 0
  gt137:bool = compare.gt(call135,n136)
  n138:u64 = const 138
  call139:u64 = call(data,call131,n138) {"function":"f2"}
  n140:u64 = const 53
  call141:u64 = call(data,call139,n140) {"function":"f12"}
  n142:u64 = const 0
  gt143:bool = compare.gt(call141,n142)
  n144:usize = const 88
  word145:u64 = buffer.load.u64.le(work,n144)
  n146:u64 = const 63
  call147:u64 = call(data,word2,n146) {"function":"f2"}
  call148:u64 = call(data,word145,call147) {"function":"f5"}
  n149:u64 = const 0
  gt150:bool = compare.gt(call148,n149)
  n151:usize = const 152
  word152:u64 = buffer.load.u64.le(work,n151)
  n153:u64 = const 100
  call154:u64 = call(data,word2,n153) {"function":"f2"}
  call155:u64 = call(data,word152,call154) {"function":"f5"}
  n156:u64 = const 0
  gt157:bool = compare.gt(call155,n156)
  n158:usize = const 176
  word159:u64 = buffer.load.u64.le(work,n158)
  n160:u64 = const 101
  call161:u64 = call(data,word2,n160) {"function":"f2"}
  call162:u64 = call(data,word159,call161) {"function":"f5"}
  n163:u64 = const 0
  gt164:bool = compare.gt(call162,n163)
  n165:u64 = const 90
  call166:u64 = call(data,word2,n165) {"function":"f2"}
  n167:u64 = const 1
  call168:u64 = call(data,call166,n167) {"function":"f4"}
  n169:usize = const 128
  word170:u64 = buffer.load.u64.le(work,n169)
  n171:u64 = const 0
  call172:u64 = call(data,call166,n171) {"function":"f4"}
  call173:u64 = call(data,word170,call172) {"function":"f5"}
  n174:u64 = const 0
  gt175:bool = compare.gt(call173,n174)
  n176:usize = const 168
  word177:u64 = buffer.load.u64.le(work,n176)
  call178:u64 = call(data,word177,call168) {"function":"f5"}
  n179:u64 = const 0
  gt180:bool = compare.gt(call178,n179)
  call181:u64 = call(data,call168) {"function":"f1"}
  n182:u64 = const 1
  add183:u64 = int.add.wrap(call181,n182)
  call184:u64 = call(data,call166) {"function":"f1"}
  eq185:bool = compare.eq(add183,call184)
  n186:u64 = const 115
  call187:u64 = call(data,word2,n186) {"function":"f2"}
  n188:u64 = const 182
  call189:u64 = call(data,call187,n188) {"function":"f12"}
  n190:u64 = const 0
  gt191:bool = compare.gt(call189,n190)
  n192:u64 = const 115
  call193:u64 = call(data,word2,n192) {"function":"f2"}
  n194:u64 = const 183
  call195:u64 = call(data,call193,n194) {"function":"f12"}
  n196:u64 = const 0
  gt197:bool = compare.gt(call195,n196)
  pick198:bool = select(gt12,gt191,gt197)
  n199:u64 = const 1
  add200:u64 = int.add.wrap(word2,n199)
  n201:u64 = const 36
  call202:u64 = call(data,word2,n201) {"function":"f2"}
  n203:u64 = const 0
  gt204:bool = compare.gt(call202,n203)
  n205:u64 = const 36
  call206:u64 = call(data,add200,n205) {"function":"f3"}
  eq207:bool = compare.eq(call202,call206)
  call208:u64 = call(data,call202) {"function":"f1"}
  n209:u64 = const 1
  add210:u64 = int.add.wrap(call208,n209)
  n211:u64 = const 115
  call212:u64 = call(data,word2,n211) {"function":"f2"}
  n213:u64 = const 0
  gt214:bool = compare.gt(call212,n213)
  n215:u64 = const 115
  call216:u64 = call(data,add210,n215) {"function":"f3"}
  eq217:bool = compare.eq(call212,call216)
  call218:u64 = call(data,call212) {"function":"f1"}
  n219:u64 = const 1
  add220:u64 = int.add.wrap(call218,n219)
  n221:u64 = const 63
  call222:u64 = call(data,word2,n221) {"function":"f2"}
  n223:u64 = const 0
  gt224:bool = compare.gt(call222,n223)
  n225:u64 = const 63
  call226:u64 = call(data,add220,n225) {"function":"f3"}
  eq227:bool = compare.eq(call222,call226)
  call228:u64 = call(data,call222) {"function":"f1"}
  n229:u64 = const 1
  add230:u64 = int.add.wrap(call228,n229)
  n231:u64 = const 109
  call232:u64 = call(data,word2,n231) {"function":"f2"}
  n233:u64 = const 0
  gt234:bool = compare.gt(call232,n233)
  n235:u64 = const 109
  call236:u64 = call(data,add230,n235) {"function":"f3"}
  eq237:bool = compare.eq(call232,call236)
  call238:u64 = call(data,call232) {"function":"f1"}
  n239:u64 = const 1
  add240:u64 = int.add.wrap(call238,n239)
  n241:u64 = const 111
  call242:u64 = call(data,word2,n241) {"function":"f2"}
  n243:u64 = const 0
  gt244:bool = compare.gt(call242,n243)
  n245:u64 = const 111
  call246:u64 = call(data,add240,n245) {"function":"f3"}
  eq247:bool = compare.eq(call242,call246)
  call248:u64 = call(data,call242) {"function":"f1"}
  n249:u64 = const 1
  add250:u64 = int.add.wrap(call248,n249)
  n251:u64 = const 100
  call252:u64 = call(data,word2,n251) {"function":"f2"}
  n253:u64 = const 0
  gt254:bool = compare.gt(call252,n253)
  n255:u64 = const 100
  call256:u64 = call(data,add250,n255) {"function":"f3"}
  eq257:bool = compare.eq(call252,call256)
  call258:u64 = call(data,call252) {"function":"f1"}
  n259:u64 = const 1
  add260:u64 = int.add.wrap(call258,n259)
  n261:u64 = const 101
  call262:u64 = call(data,word2,n261) {"function":"f2"}
  n263:u64 = const 0
  gt264:bool = compare.gt(call262,n263)
  n265:u64 = const 101
  call266:u64 = call(data,add260,n265) {"function":"f3"}
  eq267:bool = compare.eq(call262,call266)
  call268:u64 = call(data,call262) {"function":"f1"}
  n269:u64 = const 1
  add270:u64 = int.add.wrap(call268,n269)
  n271:u64 = const 90
  call272:u64 = call(data,word2,n271) {"function":"f2"}
  n273:u64 = const 0
  gt274:bool = compare.gt(call272,n273)
  n275:u64 = const 90
  call276:u64 = call(data,add270,n275) {"function":"f3"}
  eq277:bool = compare.eq(call272,call276)
  call278:u64 = call(data,call272) {"function":"f1"}
  n279:u64 = const 1
  add280:u64 = int.add.wrap(call278,n279)
  call281:u64 = call(data,word2) {"function":"f1"}
  eq282:bool = compare.eq(add280,call281)
  n283:u64 = const 0
  n284:u64 = const 2
  pick285:u64 = select(gt12,n283,n284)
  n286:usize = const 424
  _ = buffer.store.u64.le(work,n286,pick285)
  both287:bool = bool.and(either65,gt71)
  both288:bool = bool.and(both287,gt74)
  both289:bool = bool.and(both288,gt80)
  both290:bool = bool.and(both289,gt86)
  both291:bool = bool.and(both290,gt92)
  both292:bool = bool.and(both291,gt98)
  both293:bool = bool.and(both292,gt104)
  both294:bool = bool.and(both293,gt110)
  both295:bool = bool.and(both294,gt117)
  both296:bool = bool.and(both295,gt123)
  both297:bool = bool.and(both296,gt129)
  both298:bool = bool.and(both297,gt137)
  both299:bool = bool.and(both298,gt143)
  both300:bool = bool.and(both299,gt150)
  both301:bool = bool.and(both300,gt157)
  both302:bool = bool.and(both301,gt164)
  both303:bool = bool.and(both302,gt175)
  both304:bool = bool.and(both303,gt180)
  both305:bool = bool.and(both304,eq185)
  both306:bool = bool.and(both305,pick198)
  both307:bool = bool.and(both306,gt204)
  both308:bool = bool.and(both307,eq207)
  both309:bool = bool.and(both308,gt214)
  both310:bool = bool.and(both309,eq217)
  both311:bool = bool.and(both310,gt224)
  both312:bool = bool.and(both311,eq227)
  both313:bool = bool.and(both312,gt234)
  both314:bool = bool.and(both313,eq237)
  both315:bool = bool.and(both314,gt244)
  both316:bool = bool.and(both315,eq247)
  both317:bool = bool.and(both316,gt254)
  both318:bool = bool.and(both317,eq257)
  both319:bool = bool.and(both318,gt264)
  both320:bool = bool.and(both319,eq267)
  both321:bool = bool.and(both320,gt274)
  both322:bool = bool.and(both321,eq277)
  both323:bool = bool.and(both322,eq282)
  n324:u64 = const 31
  n325:u64 = const 0
  pick326:u64 = select(both323,n324,n325)
  ret(pick326)
end
# Continue exact literals at 181
fn f58(data:readbuf,pos:u64,token:u64) -> (u64) effects(read,write,trap) entry(start)
block start(*)
  n1:u64 = const 0
  gt2:bool = compare.gt(pos,n1)
  branch gt2 ok1(data,pos,token) refuse()
block ok1(data3:readbuf,pos4:u64,token5:u64)
# Literal 181 "\"values\":"
  n6:u64 = const 181
  eq7:bool = compare.eq(token5,n6)
  branch eq7 check181(data3,pos4) next181(data3,pos4,token5)
block check181(data8:readbuf,pos9:u64)
  n10:u64 = const 2482439374615180834
  n11:u64 = const 58
  n12:u64 = const 0
  n13:u64 = const 9
  call14:u64 = call(data8,pos9,n13,n10,n11,n12,n12) {"function":"f85"}
  ret(call14)
block next181(data15:readbuf,pos16:u64,token17:u64)
# Literal 182 "\"guard-approve-empty\""
  n18:u64 = const 182
  eq19:bool = compare.eq(token17,n18)
  branch eq19 check182(data15,pos16) next182(data15,pos16,token17)
block check182(data20:readbuf,pos21:u64)
  n22:u64 = const 7002363438055122722
  n23:u64 = const 7290594931133018224
  n24:u64 = const 148066562157
  n25:u64 = const 0
  n26:u64 = const 21
  call27:u64 = call(data20,pos21,n26,n22,n23,n24,n25) {"function":"f85"}
  ret(call27)
block next182(data28:readbuf,pos29:u64,token30:u64)
# Literal 183 "\"guard-approve-restored\""
  n31:u64 = const 183
  eq32:bool = compare.eq(token30,n31)
  branch eq32 check183(data28,pos29) next183(data28,pos29,token30)
block check183(data33:readbuf,pos34:u64)
  n35:u64 = const 7002363438055122722
  n36:u64 = const 8227343653626081392
  n37:u64 = const 2478217237131195237
  n38:u64 = const 0
  n39:u64 = const 24
  call40:u64 = call(data33,pos34,n39,n35,n36,n37,n38) {"function":"f85"}
  ret(call40)
block next183(data41:readbuf,pos42:u64,token43:u64)
  n44:u64 = const 0
  ret(n44)
block refuse()
  n45:u64 = const 0
  ret(n45)
end
# Check the two policy inputs, observed ELF sizes, six evidence bodies and one exact pending proposal.
fn f87(data:readbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(*)
  n1:usize = const 8
  word2:u64 = buffer.load.u64.le(data,n1)
  n3:u64 = const 1
  le4:bool = compare.le(word2,n3)
  n5:usize = const 16
  word6:u64 = buffer.load.u64.le(data,n5)
  n7:u64 = const 1
  ge8:bool = compare.ge(word6,n7)
  n9:usize = const 16
  word10:u64 = buffer.load.u64.le(data,n9)
  n11:u64 = const 67108864
  le12:bool = compare.le(word10,n11)
  n13:usize = const 24
  word14:u64 = buffer.load.u64.le(data,n13)
  n15:u64 = const 1
  ge16:bool = compare.ge(word14,n15)
  n17:usize = const 32
  word18:u64 = buffer.load.u64.le(data,n17)
  n19:u64 = const 1
  ge20:bool = compare.ge(word18,n19)
  n21:usize = const 24
  word22:u64 = buffer.load.u64.le(data,n21)
  n23:u64 = const 67108864
  le24:bool = compare.le(word22,n23)
  n25:usize = const 32
  word26:u64 = buffer.load.u64.le(data,n25)
  n27:u64 = const 67108864
  le28:bool = compare.le(word26,n27)
  both29:bool = bool.and(le4,ge8)
  both30:bool = bool.and(both29,le12)
  both31:bool = bool.and(both30,ge16)
  both32:bool = bool.and(both31,ge20)
  both33:bool = bool.and(both32,le24)
  both34:bool = bool.and(both33,le28)
  branch both34 ok1(data,work) refuse()
block ok1(data35:readbuf,work36:mutbuf)
  n37:usize = const 40
  word38:u64 = buffer.load.u64.le(data35,n37)
  n39:u64 = const 8388608
  le40:bool = compare.le(word38,n39)
  n41:usize = const 48
  word42:u64 = buffer.load.u64.le(data35,n41)
  n43:u64 = const 8388608
  le44:bool = compare.le(word42,n43)
  n45:usize = const 56
  word46:u64 = buffer.load.u64.le(data35,n45)
  n47:u64 = const 8388608
  le48:bool = compare.le(word46,n47)
  n49:usize = const 64
  word50:u64 = buffer.load.u64.le(data35,n49)
  n51:u64 = const 8388608
  le52:bool = compare.le(word50,n51)
  n53:usize = const 72
  word54:u64 = buffer.load.u64.le(data35,n53)
  n55:u64 = const 8388608
  le56:bool = compare.le(word54,n55)
  n57:usize = const 80
  word58:u64 = buffer.load.u64.le(data35,n57)
  n59:u64 = const 8388608
  le60:bool = compare.le(word58,n59)
  n61:usize = const 88
  word62:u64 = buffer.load.u64.le(data35,n61)
  n63:u64 = const 8388608
  le64:bool = compare.le(word62,n63)
  n65:usize = const 88
  word66:u64 = buffer.load.u64.le(data35,n65)
  n67:u64 = const 16384
  le68:bool = compare.le(word66,n67)
  both69:bool = bool.and(le40,le44)
  both70:bool = bool.and(both69,le48)
  both71:bool = bool.and(both70,le52)
  both72:bool = bool.and(both71,le56)
  both73:bool = bool.and(both72,le60)
  both74:bool = bool.and(both73,le64)
  both75:bool = bool.and(both74,le68)
  branch both75 ok2(data35,work36) refuse()
block ok2(data76:readbuf,work77:mutbuf)
  n78:u64 = const 96
  n79:usize = const 328
  _ = buffer.store.u64.le(work77,n79,n78)
  n80:usize = const 40
  word81:u64 = buffer.load.u64.le(data76,n80)
  add82:u64 = int.add.wrap(n78,word81)
  gt83:bool = compare.gt(add82,n78)
  call84:u64 = call(data76,n78) {"function":"f1"}
  eq85:bool = compare.eq(call84,add82)
  n86:usize = const 336
  _ = buffer.store.u64.le(work77,n86,add82)
  n87:usize = const 48
  word88:u64 = buffer.load.u64.le(data76,n87)
  add89:u64 = int.add.wrap(add82,word88)
  gt90:bool = compare.gt(add89,add82)
  call91:u64 = call(data76,add82) {"function":"f1"}
  eq92:bool = compare.eq(call91,add89)
  n93:usize = const 344
  _ = buffer.store.u64.le(work77,n93,add89)
  n94:usize = const 56
  word95:u64 = buffer.load.u64.le(data76,n94)
  add96:u64 = int.add.wrap(add89,word95)
  gt97:bool = compare.gt(add96,add89)
  call98:u64 = call(data76,add89) {"function":"f1"}
  eq99:bool = compare.eq(call98,add96)
  n100:usize = const 352
  _ = buffer.store.u64.le(work77,n100,add96)
  n101:usize = const 64
  word102:u64 = buffer.load.u64.le(data76,n101)
  add103:u64 = int.add.wrap(add96,word102)
  gt104:bool = compare.gt(add103,add96)
  call105:u64 = call(data76,add96) {"function":"f1"}
  eq106:bool = compare.eq(call105,add103)
  n107:usize = const 360
  _ = buffer.store.u64.le(work77,n107,add103)
  n108:usize = const 72
  word109:u64 = buffer.load.u64.le(data76,n108)
  add110:u64 = int.add.wrap(add103,word109)
  gt111:bool = compare.gt(add110,add103)
  call112:u64 = call(data76,add103) {"function":"f1"}
  eq113:bool = compare.eq(call112,add110)
  n114:usize = const 368
  _ = buffer.store.u64.le(work77,n114,add110)
  n115:usize = const 80
  word116:u64 = buffer.load.u64.le(data76,n115)
  add117:u64 = int.add.wrap(add110,word116)
  gt118:bool = compare.gt(add117,add110)
  call119:u64 = call(data76,add110) {"function":"f1"}
  eq120:bool = compare.eq(call119,add117)
  n121:usize = const 376
  _ = buffer.store.u64.le(work77,n121,add117)
  n122:usize = const 88
  word123:u64 = buffer.load.u64.le(data76,n122)
  add124:u64 = int.add.wrap(add117,word123)
  gt125:bool = compare.gt(add124,add117)
  call126:u64 = call(data76,add117) {"function":"f1"}
  eq127:bool = compare.eq(call126,add124)
  extent128:usize = buffer.len(data76)
  as129:u64 = int.cast(extent128) {"mode":"wrap"}
  lt130:bool = compare.lt(add124,as129)
  both131:bool = bool.and(gt83,eq85)
  both132:bool = bool.and(both131,gt90)
  both133:bool = bool.and(both132,eq92)
  both134:bool = bool.and(both133,gt97)
  both135:bool = bool.and(both134,eq99)
  both136:bool = bool.and(both135,gt104)
  both137:bool = bool.and(both136,eq106)
  both138:bool = bool.and(both137,gt111)
  both139:bool = bool.and(both138,eq113)
  both140:bool = bool.and(both139,gt118)
  both141:bool = bool.and(both140,eq120)
  both142:bool = bool.and(both141,gt125)
  both143:bool = bool.and(both142,eq127)
  both144:bool = bool.and(both143,lt130)
  n145:u64 = const 0
  pick146:u64 = select(both144,add124,n145)
  ret(pick146)
block refuse()
  n147:u64 = const 0
  ret(n147)
end
# Cost-incomplete requests and insufficient savings retain the baseline and produce no dispatch bytes.
fn f88(data:readbuf,out:mutbuf,work:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(*)
  call1:u64 = call(data,work) {"function":"f77"}
  n2:u64 = const 0
  gt3:bool = compare.gt(call1,n2)
  branch gt3 ok1(data,out,work) refuse()
block ok1(data4:readbuf,out5:mutbuf,work6:mutbuf)
  call7:u64 = call(data4,work6) {"function":"f78"}
  n8:u64 = const 0
  gt9:bool = compare.gt(call7,n8)
  branch gt9 ok2(data4,out5,work6) refuse()
block ok2(data10:readbuf,out11:mutbuf,work12:mutbuf)
  call13:u64 = call(data10,work12) {"function":"f79"}
  n14:u64 = const 0
  gt15:bool = compare.gt(call13,n14)
  branch gt15 ok3(data10,out11,work12) refuse()
block ok3(data16:readbuf,out17:mutbuf,work18:mutbuf)
  n19:usize = const 24
  word20:u64 = buffer.load.u64.le(data16,n19)
  n21:usize = const 400
  word22:u64 = buffer.load.u64.le(work18,n21)
  eq23:bool = compare.eq(word20,word22)
  n24:usize = const 32
  word25:u64 = buffer.load.u64.le(data16,n24)
  n26:usize = const 408
  word27:u64 = buffer.load.u64.le(work18,n26)
  eq28:bool = compare.eq(word25,word27)
  extent29:usize = buffer.len(out17)
  as30:u64 = int.cast(extent29) {"mode":"wrap"}
  n31:usize = const 88
  word32:u64 = buffer.load.u64.le(data16,n31)
  n33:u64 = const 32
  add34:u64 = int.add.wrap(word32,n33)
  ge35:bool = compare.ge(as30,add34)
  both36:bool = bool.and(eq23,eq28)
  both37:bool = bool.and(both36,ge35)
  branch both37 ok4(data16,out17,work18) refuse()
block ok4(data38:readbuf,out39:mutbuf,work40:mutbuf)
  n41:usize = const 336
  word42:u64 = buffer.load.u64.le(work40,n41)
  n43:u64 = const 150
  call44:u64 = call(data38,word42,n43) {"function":"f2"}
  n45:u64 = const 72
  call46:u64 = call(data38,call44,n45) {"function":"f12"}
  n47:u64 = const 0
  gt48:bool = compare.gt(call46,n47)
  n49:u64 = const 151
  call50:u64 = call(data38,word42,n49) {"function":"f2"}
  n51:u64 = const 72
  call52:u64 = call(data38,call50,n51) {"function":"f12"}
  n53:u64 = const 0
  gt54:bool = compare.gt(call52,n53)
  n55:u64 = const 152
  call56:u64 = call(data38,word42,n55) {"function":"f2"}
  n57:u64 = const 72
  call58:u64 = call(data38,call56,n57) {"function":"f12"}
  n59:u64 = const 0
  gt60:bool = compare.gt(call58,n59)
  both61:bool = bool.and(gt48,gt54)
  both62:bool = bool.and(both61,gt60)
  n63:u64 = const 0
  n64:u64 = const 1
  eq65:bool = compare.eq(n63,n64)
  n66:usize = const 8
  word67:u64 = buffer.load.u64.le(data38,n66)
  n68:u64 = const 1
  eq69:bool = compare.eq(word67,n68)
  pick70:bool = select(both62,eq65,eq69)
  n71:usize = const 24
  word72:u64 = buffer.load.u64.le(data38,n71)
  n73:usize = const 32
  word74:u64 = buffer.load.u64.le(data38,n73)
  sub75:u64 = int.sub.wrap(word72,word74)
  n76:usize = const 16
  word77:u64 = buffer.load.u64.le(data38,n76)
  ge78:bool = compare.ge(sub75,word77)
  n79:u64 = const 3
  n80:u64 = const 1
  n81:u64 = const 2
  pick82:u64 = select(ge78,n80,n81)
  pick83:u64 = select(pick70,n79,pick82)
  n84:usize = const 0
  _ = buffer.store.u64.le(out39,n84,pick83)
  n85:usize = const 24
  word86:u64 = buffer.load.u64.le(data38,n85)
  n87:usize = const 8
  _ = buffer.store.u64.le(out39,n87,word86)
  n88:usize = const 32
  word89:u64 = buffer.load.u64.le(data38,n88)
  n90:usize = const 16
  _ = buffer.store.u64.le(out39,n90,word89)
  n91:usize = const 424
  word92:u64 = buffer.load.u64.le(work40,n91)
  n93:usize = const 24
  _ = buffer.store.u64.le(out39,n93,word92)
  n94:u64 = const 1
  eq95:bool = compare.eq(pick83,n94)
  branch eq95 permit(data38,out39,work40) retain()
block retain()
  n96:u64 = const 32
  ret(n96)
block permit(data97:readbuf,out98:mutbuf,work99:mutbuf)
  n100:usize = const 376
  word101:u64 = buffer.load.u64.le(work99,n100)
  n102:usize = const 88
  word103:u64 = buffer.load.u64.le(data97,n102)
  call104:u64 = call(data97,out98,word101,word103) {"function":"f89"}
  ret(call104)
block refuse()
  n105:u64 = const 0
  ret(n105)
end
# Only the exact validated proposal can be emitted by a successful preflight.
fn f89(data:readbuf,out:mutbuf,base:u64,width:u64) -> (u64) effects(read,write,trap) entry(start)
block start(*)
  n1:u64 = const 32
  jump copy(data,out,base,width,n1)
block copy(data2:readbuf,out3:mutbuf,i4:u64,remaining5:u64,dest6:u64)
  n7:u64 = const 0
  eq8:bool = compare.eq(remaining5,n7)
  branch eq8 finish(dest6) writeNext(data2,out3,i4,remaining5,dest6)
block writeNext(data9:readbuf,out10:mutbuf,i11:u64,remaining12:u64,dest13:u64)
  as14:usize = int.cast(dest13) {"mode":"wrap"}
  as15:usize = int.cast(i11) {"mode":"wrap"}
  byte16:u8 = buffer.load(data9,as15)
  _ = buffer.store(out10,as14,byte16)
  n17:u64 = const 1
  add18:u64 = int.add.wrap(i11,n17)
  n19:u64 = const 1
  sub20:u64 = int.sub.wrap(remaining12,n19)
  n21:u64 = const 1
  add22:u64 = int.add.wrap(dest13,n21)
  jump copy(data9,out10,add18,sub20,add22)
block finish(position23:u64)
  ret(position23)
end
