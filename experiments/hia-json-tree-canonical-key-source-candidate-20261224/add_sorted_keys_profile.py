"""Explicit new HJSZ0003 canonical-key source, preserving prior HJSZ0002."""
from pathlib import Path
import re,sys
SRC,OUT=map(Path,sys.argv[1:3]);raw=SRC.read_text();raw=raw.replace('hepta.hia.program.v9 json_tree_utf8_size\n','hepta.hia.program.v9 json_tree_sorted_size\n',1)
oldmagic=str(int.from_bytes(b'HJSZ0002','little'));newmagic=str(int.from_bytes(b'HJSZ0003','little'));assert raw.count(oldmagic)==1;raw=raw.replace(oldmagic,newmagic)
start=raw.index('fn json_tree_size(');prior=raw[:start];main=raw[start:]
helper='''fn key_lex_lt(content:readbuf,previous:usize,current:usize) -> (bool) effects(read,trap) entry(entry)
block entry(content:readbuf,previous:usize,current:usize)
  one:usize = const() {"value":1}
  nine:usize = const() {"value":9}
  pa:usize = int.add.wrap(previous,one)
  ca:usize = int.add.wrap(current,one)
  plen:u64 = buffer.load.u64.le(content,pa)
  clen:u64 = buffer.load.u64.le(content,ca)
  ps:usize = int.add.wrap(previous,nine)
  cs:usize = int.add.wrap(current,nine)
  pn:usize = int.cast(plen) {"mode":"wrap"}
  cn:usize = int.cast(clen) {"mode":"wrap"}
  lt:bool = compare.lt(pn,cn)
  minlen:usize = select(lt,pn,cn)
  zero:usize = const() {"value":0}
  jump loop(content,ps,cs,pn,cn,minlen,zero)
block loop(lv:readbuf,lp:usize,lc:usize,lpn:usize,lcn:usize,lm:usize,li:usize)
  more:bool = compare.lt(li,lm)
  branch more pair(lv,lp,lc,lpn,lcn,lm,li) finish(lv,lpn,lcn)
block pair(pv:readbuf,pp:usize,pc:usize,ppn:usize,pcn:usize,pm:usize,pi:usize)
  pindex:usize = int.add.wrap(pp,pi)
  cindex:usize = int.add.wrap(pc,pi)
  a:u8 = buffer.load(pv,pindex)
  b:u8 = buffer.load(pv,cindex)
  equal:bool = compare.eq(a,b)
  branch equal next(pv,pp,pc,ppn,pcn,pm,pi) mismatch(pv,a,b)
block next(nv:readbuf,np:usize,nc:usize,npn:usize,ncn:usize,nm:usize,ni:usize)
  one_next:usize = const() {"value":1}
  ni_next:usize = int.add.wrap(ni,one_next)
  jump loop(nv,np,nc,npn,ncn,nm,ni_next)
block mismatch(mv:readbuf,ma:u8,mb:u8)
  cmp:bool = compare.lt(ma,mb)
  ret(cmp)
block finish(fv:readbuf,fpn:usize,fcn:usize)
  shorter:bool = compare.lt(fpn,fcn)
  ret(shorter)
end
fn key_consume_lo(stack:u64,lo:u64,mid:u64) -> (u64) effects(trap) entry(entry)
block entry(stack:u64,lo:u64,mid:u64)
  mask:u64 = const() {"value":255}
  low:u64 = bit.and(stack,mask)
  one:u64 = const() {"value":1}
  last:bool = compare.eq(low,one)
  s20:u64 = const() {"value":20}
  s44:u64 = const() {"value":44}
  shifted:u64 = int.shr.checked(lo,s20)
  carry:u64 = int.shl.checked(mid,s44)
  popped:u64 = bit.or(shifted,carry)
  result:u64 = select(last,popped,lo)
  ret(result)
end
fn key_consume_mid(stack:u64,mid:u64,hi:u64) -> (u64) effects(trap) entry(entry)
block entry(stack:u64,mid:u64,hi:u64)
  mask:u64 = const() {"value":255}
  low:u64 = bit.and(stack,mask)
  one:u64 = const() {"value":1}
  last:bool = compare.eq(low,one)
  s20:u64 = const() {"value":20}
  s44:u64 = const() {"value":44}
  shifted:u64 = int.shr.checked(mid,s20)
  carry:u64 = int.shl.checked(hi,s44)
  popped:u64 = bit.or(shifted,carry)
  result:u64 = select(last,popped,mid)
  ret(result)
end
fn key_consume_hi(stack:u64,hi:u64) -> (u64) effects(trap) entry(entry)
block entry(stack:u64,hi:u64)
  mask:u64 = const() {"value":255}
  low:u64 = bit.and(stack,mask)
  one:u64 = const() {"value":1}
  last:bool = compare.eq(low,one)
  s20:u64 = const() {"value":20}
  popped:u64 = int.shr.checked(hi,s20)
  result:u64 = select(last,popped,hi)
  ret(result)
end
'''
# Add key-history scalar limbs to each ordinary state block and its edges.
exclude={'entry','header','invalid','finish','success'}
names=re.findall(r'^block ([A-Za-z0-9_]+)\(',main,re.M)
keys={n:(n+'_kl',n+'_km',n+'_kh') for n in names if n not in exclude}
lines=main.splitlines();out=[];current=None
for line in lines:
 m=re.match(r'^block ([A-Za-z0-9_]+)\((.*)\)$',line)
 if m:
  current=m.group(1)
  if current in keys:line='block '+current+'('+m.group(2)+','+','.join(x+':u64' for x in keys[current])+')'
 elif current is not None and (line.startswith('  jump ') or line.startswith('  branch ')):
  def update(m):
   name,arg=m.groups()
   if name not in keys:return m.group(0)
   extra=keys[current] if current in keys else ('zero_root','zero_root','zero_root')
   return name+'('+arg+','+','.join(extra)+')'
  line=re.sub(r'([A-Za-z0-9_]+)\(([^()]*)\)',update,line)
 out.append(line)
main='\n'.join(out)+'\n'
old_line='  branch type_valid tag0(pv,pn,next_pos,ns,nf,nd,pt,tag,payload,read_record_kl,read_record_km,read_record_kh) invalid(pv)\n'
insert='''  branch type_valid key_case(pv,pn,pi,next_pos,ps,ns,nf,nd,pt,tag,payload,key,read_record_kl,read_record_km,read_record_kh) invalid(pv)
block key_case(kv:readbuf,kn:usize,koldpos:usize,knext:usize,koldstack:u64,ks:u64,kf:u64,kd:u64,kt:u64,ktag:u8,kdata:u64,kexpected:bool,klo:u64,kmi:u64,khi:u64)
  branch kexpected key_length(kv,kn,koldpos,knext,ks,kf,kd,kt,ktag,kdata,klo,kmi,khi) key_consume(kv,kn,knext,koldstack,ks,kf,kd,kt,ktag,kdata,klo,kmi,khi)
block key_consume(kcv:readbuf,kcn:usize,kci:usize,kcold:u64,kcs:u64,kcf:u64,kcd:u64,kct:u64,kctag:u8,kcdata:u64,kclo:u64,kcmi:u64,kchi:u64)
  new_klo:u64 = call(kcold,kclo,kcmi) {"function":"key_consume_lo"}
  new_kmi:u64 = call(kcold,kcmi,kchi) {"function":"key_consume_mid"}
  new_khi:u64 = call(kcold,kchi) {"function":"key_consume_hi"}
  jump tag0(kcv,kcn,kci,kcs,kcf,kcd,kct,kctag,kcdata,new_klo,new_kmi,new_khi)
block key_length(klv:readbuf,kln:usize,klold:usize,kli:usize,kls:u64,klf:u64,kld:u64,klt:u64,kltag:u8,kldata:u64,kllo:u64,klmi:u64,klhi:u64)
  klrem:usize = int.sub.wrap(kln,kli)
  klrem64:u64 = int.cast(klrem) {"mode":"wrap"}
  klfit:bool = compare.ge(klrem64,kldata)
  branch klfit key_lookup(klv,kln,klold,kli,kls,klf,kld,klt,kltag,kldata,kllo,klmi,klhi) invalid(klv)
block key_lookup(qlv:readbuf,qln:usize,qlold:usize,qli:usize,qls:u64,qlf:u64,qld:u64,qlt:u64,qltag:u8,qldata:u64,qllo:u64,qlmi:u64,qlhi:u64)
  mask20:u64 = const() {"value":1048575}
  qprevious:u64 = bit.and(qllo,mask20)
  zero_key:u64 = const() {"value":0}
  first_key:bool = compare.eq(qprevious,zero_key)
  branch first_key key_update(qlv,qln,qlold,qli,qls,qlf,qld,qlt,qltag,qldata,qllo,qlmi,qlhi) key_compare(qlv,qln,qlold,qli,qls,qlf,qld,qlt,qltag,qldata,qllo,qlmi,qlhi,qprevious)
block key_compare(cpv:readbuf,cpn:usize,cpold:usize,cpi:usize,cps:u64,cpf:u64,cpd:u64,cpt:u64,cptag:u8,cpdata:u64,cplo:u64,cpmi:u64,cphi:u64,cprevious:u64)
  prev_one:u64 = const() {"value":1}
  prev_num:u64 = int.sub.wrap(cprevious,prev_one)
  prev_pos:usize = int.cast(prev_num) {"mode":"wrap"}
  earlier:bool = compare.lt(prev_pos,cpold)
  branch earlier key_compare_valid(cpv,cpn,cpold,cpi,cps,cpf,cpd,cpt,cptag,cpdata,cplo,cpmi,cphi,prev_pos) invalid(cpv)
block key_compare_valid(kbv:readbuf,kbn:usize,kbold:usize,kbi:usize,kbs:u64,kbf:u64,kbd:u64,kbt:u64,kbtag:u8,kbdata:u64,kblo:u64,kbmi:u64,kbhi:u64,kbprev:usize)
  ordered:bool = call(kbv,kbprev,kbold) {"function":"key_lex_lt"}
  branch ordered key_update(kbv,kbn,kbold,kbi,kbs,kbf,kbd,kbt,kbtag,kbdata,kblo,kbmi,kbhi) invalid(kbv)
block key_update(kuv:readbuf,kun:usize,kuold:usize,kui:usize,kus:u64,kuf:u64,kud:u64,kut:u64,kutag:u8,kudata:u64,kulo:u64,kumi:u64,kuhi:u64)
  mask_clear:u64 = const() {"value":18446744073708503040}
  upper_keys:u64 = bit.and(kulo,mask_clear)
  kuold64:u64 = int.cast(kuold) {"mode":"wrap"}
  one_record:u64 = const() {"value":1}
  encoded_key:u64 = int.add.wrap(kuold64,one_record)
  updated_key:u64 = bit.or(upper_keys,encoded_key)
  jump tag0(kuv,kun,kui,kus,kuf,kud,kut,kutag,kudata,updated_key,kumi,kuhi)
'''
assert old_line in main;main=main.replace(old_line,insert)
old_push='  jump advance(puv,pun,pui,new_stack,new_flags,new_depth,put,push_kl,push_km,push_kh)\n'
new_push='''  key_s20:u64 = const() {"value":20}
  key_s44:u64 = const() {"value":44}
  key_lo_shift:u64 = int.shl.checked(push_kl,key_s20)
  key_mid_shift:u64 = int.shl.checked(push_km,key_s20)
  key_hi_shift:u64 = int.shl.checked(push_kh,key_s20)
  carry_lo:u64 = int.shr.checked(push_kl,key_s44)
  carry_mid:u64 = int.shr.checked(push_km,key_s44)
  pushed_mid:u64 = bit.or(key_mid_shift,carry_lo)
  pushed_hi:u64 = bit.or(key_hi_shift,carry_mid)
  jump advance(puv,pun,pui,new_stack,new_flags,new_depth,put,key_lo_shift,pushed_mid,pushed_hi)
'''
assert old_push in main;main=main.replace(old_push,new_push)
OUT.write_text(prior+helper+main)
