fn pack_q40(q:i64) -> (i64) effects() entry(entry)
block entry(q:i64)
  z:i64 = const() {"value":0}
  leading:i64 = const() {"value":4503599627370496}
  bias:i64 = const() {"value":1034}
  signbase:i64 = const() {"value":4611686018427387904}
  sign:i64 = int.add.wrap(signbase,signbase)
  neg:bool = compare.lt(q,z)
  n:i64 = int.sub.wrap(z,q)
  absolute:i64 = select(neg,n,q)
  bit:i64 = select(neg,sign,z)
  iszero:bool = compare.eq(absolute,z)
  branch iszero zero(z) normalize(absolute,bias,leading,bit)
block normalize(v:i64,e:i64,h:i64,sgn:i64)
  ready:bool = compare.ge(v,h)
  branch ready pack(v,e,h,sgn) scale(v,e,h,sgn)
block scale(m:i64,p:i64,goal:i64,s:i64)
  one:i64 = const() {"value":1}
  dbl:i64 = int.add.wrap(m,m)
  down:i64 = int.sub.wrap(p,one)
  jump normalize(dbl,down,goal,s)
block pack(mant:i64,offset:i64,lane:i64,sbit:i64)
  exp:i64 = int.mul.wrap(offset,lane)
  pos:i64 = int.add.wrap(exp,mant)
  word:i64 = bit.or(pos,sbit)
  ret(word)
block zero(result:i64)
  ret(result)
end
