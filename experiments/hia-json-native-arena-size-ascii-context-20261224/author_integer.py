from pathlib import Path
import sys
SRC,OUT=map(Path,sys.argv[1:3]);s=SRC.read_text()
old='''  ten:u64 = const() {"value":10}
  headroom:u64 = int.sub.wrap(al,value)
  threshold:u64 = int.div.checked(headroom,ten)
  fits_value:bool = compare.le(aa,threshold)'''
new='''  signed_quot:u64 = const() {"value":922337203685477580}
  unsigned_quot:u64 = const() {"value":1844674407370955161}
  digit_eight:u64 = const() {"value":8}
  digit_five:u64 = const() {"value":5}
  quotient:u64 = select(asign,signed_quot,unsigned_quot)
  remainder:u64 = select(asign,digit_eight,digit_five)
  below:bool = compare.lt(aa,quotient)
  boundary:bool = compare.eq(aa,quotient)
  digit_ok:bool = compare.le(value,remainder)
  final_ok:bool = bool.and(boundary,digit_ok)
  fits_value:bool = bool.or(below,final_ok)'''
assert s.count(old)==1;s=s.replace(old,new)
OUT.write_text(s)
