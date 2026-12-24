from pathlib import Path
import sys
BASE,WIDE,OUT=map(Path,sys.argv[1:4]);s=BASE.read_text();w=WIDE.read_text()
st=w.index('block wide_check(');en=w.index('block read_byte(',st)
wide=w[st:en]
# All ASCII words enter only after original byte classification established a
# fresh ASCII byte. Non-ASCII and continuation paths stay original.
tp=wide.index('block clean_check(')
wide='''block wide_check(wv:readbuf,wi:usize,wn:usize,wt:u64,wb:u8)
  fast0_remaining:usize = int.sub.wrap(wn,wi)
  fast0_width:usize = const() {"value":8}
  fast0_enough:bool = compare.ge(fast0_remaining,fast0_width)
  branch fast0_enough wide_word(wv,wi,wn,wt,wb) ascii_byte(wv,wi,wn,wt,wb)
block wide_word(bv:readbuf,bi:usize,bn:usize,bt:u64,bb:u8)
  fast1_word:u64 = buffer.load.u64.le(bv,bi)
  fast1_high:u64 = const() {"value":9259542123273814144}
  fast1_ascii_bits:u64 = bit.and(fast1_word,fast1_high)
  fast1_zero:u64 = const() {"value":0}
  fast1_all_ascii:bool = compare.eq(fast1_ascii_bits,fast1_zero)
  branch fast1_all_ascii clean_check(bv,bi,bn,bt,fast1_word) ascii_byte(bv,bi,bn,bt,bb)
'''+wide[tp:]
# SSA identifiers wb etc are new; block read_byte uses rv,ri etc.
old='  branch ascii ascii_byte(fv,fi,fn,ft,fb) starter(fv,fi,fn,ft,fb)'
assert s.count(old)==1
s=s.replace(old,'  branch ascii wide_check(fv,fi,fn,ft,fb) starter(fv,fi,fn,ft,fb)\n'+wide.rstrip())
OUT.write_text(s)
