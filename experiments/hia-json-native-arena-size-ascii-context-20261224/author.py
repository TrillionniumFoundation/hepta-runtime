from pathlib import Path
import sys
BASE,WEIGHTED,OUT=map(Path,sys.argv[1:4])
s=BASE.read_text();weighted=WEIGHTED.read_text()
old='  branch more read_byte(lv,li,ln,lt,ll,lmin,lmax) done_check(lv,lt,ll)'
new='''  branch more wide_check(lv,li,ln,lt,ll,lmin,lmax) done_check(lv,lt,ll)
block wide_check(wv:readbuf,wi:usize,wn:usize,wt:u64,wl:u32,wmin:u8,wmax:u8)
  remaining:usize = int.sub.wrap(wn,wi)
  width:usize = const() {"value":8}
  enough:bool = compare.ge(remaining,width)
  zero_left:u32 = const() {"value":0}
  at_boundary:bool = compare.eq(wl,zero_left)
  can_wide:bool = bool.and(enough,at_boundary)
  branch can_wide wide_word(wv,wi,wn,wt,wl,wmin,wmax) read_byte(wv,wi,wn,wt,wl,wmin,wmax)
block wide_word(bv:readbuf,bi:usize,bn:usize,bt:u64,bl:u32,bmin:u8,bmax:u8)
  word:u64 = buffer.load.u64.le(bv,bi)
  high:u64 = const() {"value":9259542123273814144}
  ascii_bits:u64 = bit.and(word,high)
  zero:u64 = const() {"value":0}
  all_ascii:bool = compare.eq(ascii_bits,zero)
  branch all_ascii clean_check(bv,bi,bn,bt,word) read_byte(bv,bi,bn,bt,bl,bmin,bmax)
block clean_check(cv:readbuf,ci:usize,cn:usize,ct:u64,word:u64)
  high:u64 = const() {"value":9259542123273814144}
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  ones:u64 = const() {"value":72340172838076673}
  quotes:u64 = const() {"value":2459565876494606882}
  slashes:u64 = const() {"value":6655295901103053916}
  shift1:u64 = int.shl.checked(word,one)
  shift2:u64 = int.shl.checked(word,two)
  top1:u64 = bit.or(word,shift1)
  top2:u64 = bit.or(top1,shift2)
  inv_top:u64 = bit.not(top2)
  controls:u64 = bit.and(inv_top,high)
  qxor:u64 = bit.xor(word,quotes)
  qminus:u64 = int.sub.wrap(qxor,ones)
  qnot:u64 = bit.not(qxor)
  qmask:u64 = bit.and(qminus,qnot)
  sxor:u64 = bit.xor(word,slashes)
  sminus:u64 = int.sub.wrap(sxor,ones)
  snot:u64 = bit.not(sxor)
  smask:u64 = bit.and(sminus,snot)
  eqmask:u64 = bit.or(qmask,smask)
  specials:u64 = bit.and(eqmask,high)
  any_mask:u64 = bit.or(controls,specials)
  zero:u64 = const() {"value":0}
  clean:bool = compare.eq(any_mask,zero)
  branch clean plain_word(cv,ci,cn,ct) weighted_word(cv,ci,cn,ct,word)
block plain_word(pv:readbuf,pi:usize,pn:usize,pt:u64)
  eight:u64 = const() {"value":8}
  step:usize = const() {"value":8}
  next:usize = int.add.wrap(pi,step)
  total:u64 = int.add.wrap(pt,eight)
  left:u32 = const() {"value":0}
  lo:u8 = const() {"value":128}
  hi:u8 = const() {"value":191}
  jump loop(pv,next,pn,total,left,lo,hi)
block weighted_word(wv:readbuf,wi:usize,wn:usize,wt:u64,word:u64)
'''
assert s.count(old)==1
start=weighted.index('  inline_1:u64');end=weighted.index('  next_i:usize',start)
body=weighted[start:end]
assert body.count('inline_66:u32')==1
new+=body+'''  cost:u64 = int.cast(inline_66) {"mode":"wrap"}
  step:usize = const() {"value":8}
  next:usize = int.add.wrap(wi,step)
  total:u64 = int.add.wrap(wt,cost)
  left:u32 = const() {"value":0}
  lo:u8 = const() {"value":128}
  hi:u8 = const() {"value":191}
  jump loop(wv,next,wn,total,left,lo,hi)'''
# Exact decimal spelling length is known after original per-digit range and grammar checks.
# Core SSA identifiers must be unique across blocks, including parameters.
import re
head,tail=new.split('\nblock ',1);parts=tail.split('\nblock ')
renamed=[]
for j,part in enumerate(parts):
 lines=part.splitlines()
 defs=re.findall(r'\b([A-Za-z_][A-Za-z0-9_]*):(?:u64|u32|u8|usize|bool|readbuf)\b',part)
 assert len(defs)==len(set(defs)),(j,defs)
 mapping={v:f'fast{j}_{v}' for v in defs}
 rx=re.compile(r'\b('+'|'.join(map(re.escape,mapping))+r')\b')
 renamed.append(rx.sub(lambda m:mapping[m.group(0)],part))
new=head+'\nblock '+'\nblock '.join(renamed)
s=s.replace(old,new)
OUT.write_text(s)
