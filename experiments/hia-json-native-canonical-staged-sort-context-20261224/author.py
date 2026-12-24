"""Separate canonical key comparison word path on validated decoded keys."""
from pathlib import Path
import sys
BASE,OUT=map(Path,sys.argv[1:3]);s=BASE.read_text().replace('json_canonical_staged_word_application\n','json_canonical_staged_sort_application\n',1)
a=s.index('fn canon_f5(');b=s.index('fn canon_f6(',a);sub=s[a:b]
old='  branch v32 b2(v20,v21,v22,v23,v24,v25,v26,v27,v28,v29) b3(v20,v21,v22,v23,v24,v25,v26,v27,v28,v29)'
new='''  branch v32 sort_guard(v20,v21,v22,v23,v24,v25,v26,v27,v28,v29) b3(v20,v21,v22,v23,v24,v25,v26,v27,v28,v29)
block sort_guard(gw:mutbuf,ga:u64,gb:u64,gra:u64,grb:u64,gsa:u64,gsb:u64,gna:u64,gnb:u64,gi:u64)
  gr1:u64 = int.sub.wrap(gna,gi)
  gr2:u64 = int.sub.wrap(gnb,gi)
  geight:u64 = const() {"value":8}
  ga_ok:bool = compare.ge(gr1,geight)
  gb_ok:bool = compare.ge(gr2,geight)
  ggood:bool = bool.and(ga_ok,gb_ok)
  branch ggood sort_word(gw,ga,gb,gra,grb,gsa,gsb,gna,gnb,gi) b2(gw,ga,gb,gra,grb,gsa,gsb,gna,gnb,gi)
block sort_word(ww:mutbuf,wa:u64,wb:u64,wra:u64,wrb:u64,wsa:u64,wsb:u64,wna:u64,wnb:u64,wi:u64)
  wpa:u64 = int.add.wrap(wsa,wi)
  wpb:u64 = int.add.wrap(wsb,wi)
  wposa:usize = int.cast(wpa) {"mode":"wrap"}
  wposb:usize = int.cast(wpb) {"mode":"wrap"}
  wva:u64 = buffer.load.u64.be(ww,wposa)
  wvb:u64 = buffer.load.u64.be(ww,wposb)
  weq:bool = compare.eq(wva,wvb)
  branch weq sort_advance(ww,wa,wb,wra,wrb,wsa,wsb,wna,wnb,wi) sort_result(wva,wvb)
block sort_advance(aw:mutbuf,aa:u64,ab:u64,ara:u64,arb:u64,asa:u64,asb:u64,ana:u64,anb:u64,ai:u64)
  astep:u64 = const() {"value":8}
  anext:u64 = int.add.wrap(ai,astep)
  jump b1(aw,aa,ab,ara,arb,asa,asb,ana,anb,anext)
block sort_result(ra:u64,rb:u64)
  rlt:bool = compare.lt(ra,rb)
  rone:u64 = const() {"value":1}
  rzero:u64 = const() {"value":0}
  rresult:u64 = select(rlt,rone,rzero)
  ret(rresult)'''
assert sub.count(old)==1;s=s[:a]+sub.replace(old,new)+s[b:];OUT.write_text(s)
