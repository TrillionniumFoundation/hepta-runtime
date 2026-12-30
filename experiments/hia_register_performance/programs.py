# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed local three-input programs only. No caller text, paths or register proposals."""
BODIES = {
    "madd": """  product:u32 = int.mul.wrap(a,b)
  answer:u32 = int.add.wrap(product,c)
  ret(answer)""",
    "mask": """  yes:u32 = bit.and(a,c)
  inverted:u32 = bit.not(c)
  no:u32 = bit.and(b,inverted)
  result:u32 = bit.or(yes,no)
  ret(result)""",
    "affine": """  twice:u32 = int.add.wrap(a,a)
  pair:u32 = int.add.wrap(b,b)
  triple:u32 = int.add.wrap(pair,b)
  doublec:u32 = int.add.wrap(c,c)
  quad:u32 = int.add.wrap(doublec,doublec)
  five:u32 = int.add.wrap(quad,c)
  part:u32 = int.add.wrap(twice,triple)
  total:u32 = int.add.wrap(part,five)
  ret(total)""",
    "median": """  small:bool = compare.lt(a,b)
  low:u32 = select(small,a,b)
  high:u32 = select(small,b,a)
  under:bool = compare.lt(c,high)
  capped:u32 = select(under,c,high)
  above:bool = compare.gt(capped,low)
  mid:u32 = select(above,capped,low)
  ret(mid)""",
    "dist": """  lt:bool = compare.lt(a,b)
  branch lt below(a,b,c) above(a,b,c)
block below(d:u32,e:u32,f:u32)
  gap1:u32 = int.sub.wrap(e,d)
  out1:u32 = int.add.wrap(gap1,f)
  ret(out1)
block above(g:u32,h:u32,i:u32)
  gap2:u32 = int.sub.wrap(g,h)
  out2:u32 = int.add.wrap(gap2,i)
  ret(out2)""",
    "credit": """  sum:u32 = int.add.wrap(a,b)
  wrap:bool = compare.lt(sum,a)
  branch wrap overflow(c) ok(sum)
block overflow(fallback:u32)
  ret(fallback)
block ok(balance:u32)
  ret(balance)""",
    "route": """  early:bool = compare.lt(a,b)
  branch early first(a,b,c) second(a,b,c)
block first(x:u32,y:u32,z:u32)
  mix:u32 = bit.xor(x,z)
  bits:u32 = bit.and(x,y)
  ret1:u32 = int.add.wrap(mix,bits)
  ret(ret1)
block second(j:u32,k:u32,l:u32)
  offset:u32 = int.sub.wrap(k,l)
  both:u32 = bit.or(l,j)
  ret2:u32 = bit.xor(offset,both)
  ret(ret2)""",
    "defer": """  skip:bool = compare.lt(a,b)
  branch skip cheap(c) expensive(a,b,c)
block cheap(ready:u32)
  ret(ready)
block expensive(seed:u32,key:u32,t0:u32)
  scale:u32 = const 1664525
""" + "".join(f"""  v{i}:u32 = int.mul.wrap(t{i},scale)
  w{i}:u32 = int.add.wrap(v{i},seed)
  t{i+1}:u32 = bit.xor(w{i},key)
""" for i in range(8)) + "  ret(t8)",
}


def source(name):
    return f"""hia-asm.v2 hepta.hia.program.v8 bench
exports({name})
fn {name}(a:u32,b:u32,c:u32) -> (u32) effects() entry(start)
block start(*)
{BODIES[name]}
end
"""
