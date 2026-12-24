from pathlib import Path
import sys
SRC,OUT=map(Path,sys.argv[1:3]);s=SRC.read_text().replace('hia-asm.v1 hepta.hia.program.v9 json_raw_stream_ascii_context\n','hia-asm.v1 hepta.hia.program.v9 json_raw_stream_integer_length_context\n',1)
a=s.index('fn stream_number_size(');b=s.index('fn stream_size_validated(',a);part=s[a:b]
old='''block number_integer(nw:readbuf,ns:u64,nl:u64)
  ni:u64 = call(nw,ns,nl) {"function":"wire_integer_size"}
  ret(ni)'''
new='''block number_integer(nw:readbuf,ns:u64,nl:u64)
  ret(nl)'''
assert part.count(old)==1;part=part.replace(old,new);OUT.write_text(s[:a]+part+s[b:])
