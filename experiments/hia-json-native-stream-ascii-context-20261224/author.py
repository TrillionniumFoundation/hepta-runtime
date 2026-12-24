"""Explicit ASCII word context inside an already validated native JSON string."""
from pathlib import Path
import sys
BASE,OUT=map(Path,sys.argv[1:3]);s=BASE.read_text().replace('hia-asm.v1 hepta.hia.program.v9 json_raw_stream_quarter_application\n','hia-asm.v1 hepta.hia.program.v9 json_raw_stream_ascii_context\n',1)
old='''block string_loop(lw:readbuf,li:u64,lc:u64)
  unit:u64 = call(lw,li) {"function":"raw_decode_f12"}'''
new='''block string_loop(lw:readbuf,li:u64,lc:u64)
  source_len:usize = buffer.len(lw)
  source_n:u64 = int.cast(source_len) {"mode":"wrap"}
  has_more:bool = compare.lt(li,source_n)
  branch has_more wide_guard(lw,li,lc,source_n) scalar_decode(lw,li,lc)
block wide_guard(gw:readbuf,gi:u64,gc:u64,gn:u64)
  remaining:u64 = int.sub.wrap(gn,gi)
  eight:u64 = const() {"value":8}
  enough:bool = compare.ge(remaining,eight)
  branch enough word_check(gw,gi,gc) scalar_decode(gw,gi,gc)
block word_check(ww:readbuf,wi:u64,wc:u64)
  offset:usize = int.cast(wi) {"mode":"wrap"}
  word:u64 = buffer.load.u64.le(ww,offset)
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
  non_ascii:u64 = bit.and(word,high)
  control_special:u64 = bit.or(controls,specials)
  any_bad:u64 = bit.or(control_special,non_ascii)
  zero_word:u64 = const() {"value":0}
  clean:bool = compare.eq(any_bad,zero_word)
  branch clean wide_advance(ww,wi,wc) scalar_decode(ww,wi,wc)
block wide_advance(yw:readbuf,yi:u64,yc:u64)
  step:u64 = const() {"value":8}
  y_next:u64 = int.add.wrap(yi,step)
  y_sum:u64 = int.add.wrap(yc,step)
  jump string_loop(yw,y_next,y_sum)
block scalar_decode(sw:readbuf,si:u64,sc:u64)
  unit:u64 = call(sw,si) {"function":"raw_decode_f12"}'''
assert s.count(old)==1;s=s.replace(old,new)
# Original scalar decoder block parameters renamed only, exact operations and
# branch destinations unchanged. No raw preflight change.
start=s.index('block scalar_decode(sw:readbuf,si:u64,sc:u64)');end=s.index('block string_check(',start);ss=s[start:end];ss=ss.replace('lw,endpos,lc','sw,endpos,sc').replace('lw,li,lc,cp,endpos','sw,si,sc,cp,endpos')
s=s[:start]+ss+s[end:]
# Distinct original entry and pure helper names untouched.
# Give new word-block definitions unique SSA names; never rename opcodes.
import re
a=s.index('block word_check(');b=s.index('block wide_advance(',a)
block=s[a:b];defs=re.findall(r'\b([A-Za-z_][A-Za-z0-9_]*):(?:u64|u32|u8|usize|bool|readbuf)\b',block)
rx=re.compile(r'(?<![.])\b('+'|'.join(map(re.escape,defs))+r')\b')
block=rx.sub(lambda m:'ascii_'+m.group(0),block)
s=s[:a]+block+s[b:]
OUT.write_text(s)
