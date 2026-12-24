from pathlib import Path
import re,sys
BASE,CLASS,DECIMAL,FLOAT,OUT=map(Path,sys.argv[1:6]);s=BASE.read_text()
a=s.index('fn row_cost(');b=s.index('fn json_arena_size(',a);before=s[:a];row=s[a:b];main=s[b:]
row=row.replace('base:u64,endpos:u64) -> (u64) effects(read,trap)','base:u64,endpos:u64,outputs:mutbuf,workspace:mutbuf) -> (u64) effects(read,write,trap)',1)
row=row.replace('block entry(arena:readbuf,wire:readbuf,index:u64,count:u64,base:u64,endpos:u64)','block entry(arena:readbuf,wire:readbuf,index:u64,count:u64,base:u64,endpos:u64,outputs:mutbuf,workspace:mutbuf)')
pos=row.index('  value:u64 = call(arena,wire,kind,start,length,count,base,endpos) {"function":"value_cost"}')
tail=row[pos:].split('\n',1)[1]
# Exact raw numeric span is passed only to original numeric algorithms;
# no numeric cost, kind, or float bit payload is supplied by the caller.
new='''  numeric_kind:u64 = const() {"value":3}
  numeric:bool = compare.eq(kind,numeric_kind)
  branch numeric numeric_row(arena,wire,index,parent,start,length,key,key_size,base,endpos,outputs,workspace) ordinary(arena,wire,index,parent,kind,start,length,key,key_size,count,base,endpos)
block numeric_row(na:readbuf,nw:readbuf,ni:u64,np:u64,ns:u64,nl:u64,nk:u64,nks:u64,nb:u64,ne:u64,no:mutbuf,nws:mutbuf)
  classification:u32 = call(nw,ns,nl) {"function":"json_number_kind_span"}
  float_kind:u32 = const() {"value":2}
  int_max:u32 = const() {"value":1}
  is_float:bool = compare.eq(classification,float_kind)
  is_integer:bool = compare.le(classification,int_max)
  branch is_float float_row(na,nw,ni,np,ns,nl,nk,nks,nb,ne,no,nws) integer_check(na,nw,ni,np,ns,nl,nk,nks,nb,ne,is_integer)
block integer_check(ia:readbuf,iw:readbuf,ii:u64,ip:u64,is:u64,il:u64,ik:u64,iks:u64,ib:u64,ie:u64,iok:bool)
  branch iok integer_row(ia,iw,ii,ip,is,il,ik,iks,ib,ie) invalid_row(ia)
block integer_row(ra:readbuf,rw:readbuf,ri:u64,rp:u64,rs:u64,rl:u64,rk:u64,rks:u64,rb:u64,re:u64)
  integer_value:u64 = call(rw,rs,rl) {"function":"wire_integer_size"}
  jump merge(ra,ri,rp,rk,rks,rb,re,integer_value)
block float_row(fa:readbuf,fw:readbuf,fi:u64,fp:u64,fs:u64,fl:u64,fk:u64,fks:u64,fb:u64,fe:u64,fo:mutbuf,fws:mutbuf)
  status:u32 = call(fw,fo,fws,fs,fl) {"function":"span_decimal_f0"}
  success_code:u32 = const() {"value":8}
  success_float:bool = compare.eq(status,success_code)
  branch success_float float_size(fa,fi,fp,fk,fks,fb,fe,fo) invalid_row(fa)
block float_size(sa:readbuf,si:u64,sp:u64,sk:u64,sks:u64,sb:u64,se:u64,so:mutbuf)
  zero_offset:usize = const() {"value":0}
  bits:u64 = buffer.load.u64.le(so,zero_offset)
  result_float:u32 = call(bits) {"function":"json_finite_length"}
  bad_float:u32 = const() {"value":4294967295}
  finite_ok:bool = compare.ne(result_float,bad_float)
  wide_float:u64 = int.cast(result_float) {"mode":"wrap"}
  branch finite_ok merge(sa,si,sp,sk,sks,sb,se,wide_float) invalid_row(sa)
block ordinary(aa:readbuf,aw:readbuf,ai:u64,ap:u64,akind:u64,as_:u64,al:u64,ak:u64,aks:u64,ac:u64,ab:u64,ae:u64)
  ordinary_value:u64 = call(aa,aw,akind,as_,al,ac,ab,ae) {"function":"value_cost"}
  jump merge(aa,ai,ap,ak,aks,ab,ae,ordinary_value)
block merge(ma:readbuf,mi:u64,mp:u64,mk:u64,mks:u64,mb:u64,me:u64,value:u64)
'''
tail=tail.replace('call(arena,index,parent,key,key_size,base,endpos)','call(ma,mi,mp,mk,mks,mb,me)')
tail=tail.replace('\nend\n','\nblock invalid_row(xa:readbuf)\n  bad_row:u64 = const() {"value":18446744073709551615}\n  ret(bad_row)\nend\n')
row=row[:pos]+new+tail
main=main.replace('fn json_arena_size(arena:readbuf,wire:readbuf) -> (u32) effects(read,trap)','fn json_full_arena_size_bound(arena:readbuf,wire:readbuf,out_entry:mutbuf,work_entry:mutbuf) -> (u32) effects(read,write,trap)')
main=main.replace('5208772604367785521','5208772604367785522').replace('  ver_ok:bool = compare.eq(version,one)','  two_ver:u64 = const() {"value":2}\n  ver_ok:bool = compare.eq(version,two_ver)')
main=main.replace('  enough:bool = compare.ge(n,min)','''  arena_enough:bool = compare.ge(n,min)
  out_len:usize = buffer.len(out_entry)
  work_len:usize = buffer.len(work_entry)
  out_need:usize = const() {"value":8}
  work_need:usize = const() {"value":4096}
  out_ok:bool = compare.ge(out_len,out_need)
  work_ok:bool = compare.ge(work_len,work_need)
  scratch_ok:bool = bool.and(out_ok,work_ok)
  enough:bool = bool.and(arena_enough,scratch_ok)''')
lines=[];block=None
for l in main.splitlines():
 if l.startswith('block '):
  block=l[6:l.index('(')];l=l[:-1]+',out_'+block+':mutbuf,work_'+block+':mutbuf)'
 elif l.startswith('  branch ') or l.startswith('  jump '):
  l=re.sub(r'([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\)',lambda m:m.group(1)+'('+m.group(2)+((',' if m.group(2) else '')+'out_'+block+',work_'+block)+')',l)
 elif ' {"function":"row_cost"}' in l:l=l.replace(') {"function":"row_cost"}',',out_'+block+',work_'+block+') {"function":"row_cost"}')
 lines.append(l)
main='\n'.join(lines)+'\n'
before=before.replace('hia-asm.v1 hepta.hia.program.v9 json_arena_size\n','hia-asm.v1 hepta.hia.program.v9 json_full_arena_size_bound\n',1)
cls=CLASS.read_text();cls=cls[cls.index('fn json_number_kind_span('):]
dec=DECIMAL.read_text();dec=dec[dec.index('fn f0('):]
dec=re.sub(r'\bfn (f\d+)\(',r'fn span_decimal_\1(',dec);dec=re.sub(r'"function":"(f\d+)"',r'"function":"span_decimal_\1"',dec)
flt=FLOAT.read_text();flt=flt[flt.index('fn mul128('):]
OUT.write_text(before+cls+dec+flt+row+main)
