"""Private canonical-stage metadata word helpers; entire original raw decoder unchanged."""
from pathlib import Path
import sys
BASE,OUT=map(Path,sys.argv[1:3]);s=BASE.read_text().replace('json_canonical_staged_ascii_application\n','json_canonical_staged_word_application\n',1)
# Only internal canonical writer functions, not raw decoder, numeric helpers or external staging.
a=s.index('fn canon_f0(');b=s.index('fn json_canonical_staged(',a);sub=s[a:b]
before=sub.count('{"function":"raw_decode_f13"}'),sub.count('{"function":"raw_decode_f14"}')
sub=sub.replace('{"function":"raw_decode_f13"}','{"function":"canonical_word_get"}').replace('{"function":"raw_decode_f14"}','{"function":"canonical_word_put"}')
assert before[0]>0 and before[1]>0
s=s[:a]+sub+s[b:]
s+='''
fn canonical_word_get(w:mutbuf,i:u64) -> (u64) effects(read,write,trap) entry(entry_get)
block entry_get(w:mutbuf,i:u64)
  len0:usize = buffer.len(w)
  len1:u64 = int.cast(len0) {"mode":"wrap"}
  inside:bool = compare.le(i,len1)
  branch inside extent_get(w,i,len1) fallback_get(w,i)
block extent_get(ew:mutbuf,ei:u64,en:u64)
  rem:u64 = int.sub.wrap(en,ei)
  eight:u64 = const() {"value":8}
  enough:bool = compare.ge(rem,eight)
  branch enough word_get(ew,ei) fallback_get(ew,ei)
block word_get(ww:mutbuf,wi:u64)
  pos:usize = int.cast(wi) {"mode":"wrap"}
  value:u64 = buffer.load.u64.le(ww,pos)
  ret(value)
block fallback_get(fw:mutbuf,fi:u64)
  old:u64 = call(fw,fi) {"function":"raw_decode_f13"}
  ret(old)
end
fn canonical_word_put(w:mutbuf,i:u64,v:u64) -> (u64) effects(read,write,trap) entry(entry_put)
block entry_put(w:mutbuf,i:u64,v:u64)
  len0:usize = buffer.len(w)
  len1:u64 = int.cast(len0) {"mode":"wrap"}
  inside:bool = compare.le(i,len1)
  branch inside extent_put(w,i,v,len1) fallback_put(w,i,v)
block extent_put(ew:mutbuf,ei:u64,ev:u64,en:u64)
  rem:u64 = int.sub.wrap(en,ei)
  eight:u64 = const() {"value":8}
  enough:bool = compare.ge(rem,eight)
  branch enough word_put(ew,ei,ev) fallback_put(ew,ei,ev)
block word_put(ww:mutbuf,wi:u64,wv:u64)
  pos:usize = int.cast(wi) {"mode":"wrap"}
  _ = buffer.store.u64.le(ww,pos,wv)
  zero:u64 = const() {"value":0}
  ret(zero)
block fallback_put(fw:mutbuf,fi:u64,fv:u64)
  old:u64 = call(fw,fi,fv) {"function":"raw_decode_f14"}
  ret(old)
end
'''
OUT.write_text(s);print('canonical metadata call sites',before)
