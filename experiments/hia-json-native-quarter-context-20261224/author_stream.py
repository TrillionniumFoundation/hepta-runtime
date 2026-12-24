from pathlib import Path
import sys
BASE,QUARTER,OUT=map(Path,sys.argv[1:4]);s=BASE.read_text();q=QUARTER.read_text()
s=s.replace('hia-asm.v1 hepta.hia.program.v9 json_raw_stream_size_application\n','hia-asm.v1 hepta.hia.program.v9 json_raw_stream_quarter_application\n',1)
a=s.index('fn stream_number_size(');b=s.index('fn stream_size_validated(',a);part=s[a:b]
old='  branch float_kind number_float(wire,start,length,output,workspace) number_integer_check(wire,start,length,integer_kind)'
new='''  branch float_kind quarter_try(wire,start,length,output,workspace) number_integer_check(wire,start,length,integer_kind)
block quarter_try(qw:readbuf,qs:u64,ql:u64,qo:mutbuf,qws:mutbuf)
  fast:u32 = call(qw,qs,ql) {"function":"fast_quarter_size"}
  no_fast:u32 = const() {"value":0}
  applicable:bool = compare.ne(fast,no_fast)
  wide:u64 = int.cast(fast) {"mode":"wrap"}
  branch applicable number_done(qw,wide) number_float(qw,qs,ql,qo,qws)'''
# Unique IDs in original function must not collide.
new=new.replace('  wide:u64','  quarter_wide:u64').replace('number_done(qw,wide)','number_done(qw,quarter_wide)')
assert part.count(old)==1;part=part.replace(old,new)
s=s[:a]+part+s[b:]+q[q.index('fn fast_quarter_size('):]
OUT.write_text(s)
