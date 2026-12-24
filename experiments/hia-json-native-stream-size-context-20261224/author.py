"""Explicit native stream sizing after exact same full-number preflight."""
from pathlib import Path
import sys
BASE,OUT=map(Path,sys.argv[1:3]);s=BASE.read_text()
s=s.replace('hia-asm.v1 hepta.hia.program.v9 json_raw_full_size_application\n','hia-asm.v1 hepta.hia.program.v9 json_raw_stream_size_application\n',1)
# All earlier verified helpers retained; new application uses the exact
# preflight/atom/decoded functions and original numeric span path.
s+='''
fn stream_codepoint_cost(cp:u64) -> (u64) effects() entry(entry)
block entry(cp:u64)
  ascii_limit:u64 = const() {"value":128}
  ascii:bool = compare.lt(cp,ascii_limit)
  branch ascii ascii_cost(cp) unicode_cost(cp)
block ascii_cost(ap:u64)
  byte:u8 = int.cast(ap) {"mode":"wrap"}
  cost:u32 = call(byte) {"function":"encoded_byte_size"}
  wide:u64 = int.cast(cost) {"mode":"wrap"}
  ret(wide)
block unicode_cost(up:u64)
  limit2:u64 = const() {"value":2048}
  limit3:u64 = const() {"value":65536}
  lt2:bool = compare.lt(up,limit2)
  lt3:bool = compare.lt(up,limit3)
  two:u64 = const() {"value":2}
  three:u64 = const() {"value":3}
  four:u64 = const() {"value":4}
  rest:u64 = select(lt3,three,four)
  uc:u64 = select(lt2,two,rest)
  ret(uc)
end
fn stream_string_cost(wire:readbuf,start:u64) -> (u64,u64) effects(read,write,trap) entry(entry)
block entry(wire:readbuf,start:u64)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(start,one)
  two:u64 = const() {"value":2}
  jump string_loop(wire,next,two)
block string_loop(lw:readbuf,li:u64,lc:u64)
  unit:u64 = call(lw,li) {"function":"raw_decode_f12"}
  mask:u64 = const() {"value":4294967295}
  shift:u64 = const() {"value":32}
  cp:u64 = bit.and(unit,mask)
  endpos:u64 = int.shr.checked(unit,shift)
  closing:u64 = const() {"value":1114112}
  is_close:bool = compare.eq(cp,closing)
  branch is_close string_done(lw,endpos,lc) string_check(lw,li,lc,cp,endpos)
block string_check(cw:readbuf,ci:u64,cc:u64,cpv:u64,ce:u64)
  max_cp:u64 = const() {"value":1114111}
  valid_cp:bool = compare.le(cpv,max_cp)
  forward:bool = compare.gt(ce,ci)
  good:bool = bool.and(valid_cp,forward)
  branch good string_advance(cw,cc,cpv,ce) string_invalid(cw)
block string_advance(aw:readbuf,ac:u64,ap:u64,ae:u64)
  cost_cp:u64 = call(ap) {"function":"stream_codepoint_cost"}
  sum:u64 = int.add.wrap(ac,cost_cp)
  jump string_loop(aw,ae,sum)
block string_done(dw:readbuf,de:u64,dc:u64)
  ret(de,dc)
block string_invalid(iw:readbuf)
  zero:u64 = const() {"value":0}
  bad:u64 = const() {"value":18446744073709551615}
  ret(zero,bad)
end
fn stream_number_size(wire:readbuf,start:u64,length:u64,output:mutbuf,workspace:mutbuf) -> (u64) effects(read,write,trap) entry(entry)
block entry(wire:readbuf,start:u64,length:u64,output:mutbuf,workspace:mutbuf)
  kind:u32 = call(wire,start,length) {"function":"json_number_kind_span"}
  two:u32 = const() {"value":2}
  one:u32 = const() {"value":1}
  float_kind:bool = compare.eq(kind,two)
  integer_kind:bool = compare.le(kind,one)
  branch float_kind number_float(wire,start,length,output,workspace) number_integer_check(wire,start,length,integer_kind)
block number_integer_check(iw:readbuf,is:u64,il:u64,valid:bool)
  branch valid number_integer(iw,is,il) number_invalid(iw)
block number_integer(nw:readbuf,ns:u64,nl:u64)
  ni:u64 = call(nw,ns,nl) {"function":"wire_integer_size"}
  ret(ni)
block number_float(fw:readbuf,fs:u64,fl:u64,fo:mutbuf,fws:mutbuf)
  status:u32 = call(fw,fo,fws,fs,fl) {"function":"span_decimal_f0"}
  good_status:u32 = const() {"value":8}
  ok:bool = compare.eq(status,good_status)
  branch ok number_bits(fw,fo) number_invalid(fw)
block number_bits(bw:readbuf,bo:mutbuf)
  zero_offset:usize = const() {"value":0}
  bits:u64 = buffer.load.u64.le(bo,zero_offset)
  cost:u32 = call(bits) {"function":"json_finite_length"}
  bad32:u32 = const() {"value":4294967295}
  success:bool = compare.ne(cost,bad32)
  wide:u64 = int.cast(cost) {"mode":"wrap"}
  branch success number_done(bw,wide) number_invalid(bw)
block number_done(dw:readbuf,dc:u64)
  ret(dc)
block number_invalid(xw:readbuf)
  bad:u64 = const() {"value":18446744073709551615}
  ret(bad)
end
fn stream_size_validated(wire:readbuf,output:mutbuf,workspace:mutbuf) -> (u32) effects(read,write,trap) entry(entry)
block entry(wire:readbuf,output:mutbuf,workspace:mutbuf)
  length:usize = buffer.len(wire)
  n:u64 = int.cast(length) {"mode":"wrap"}
  z:u64 = const() {"value":0}
  jump loop(wire,output,workspace,n,z,z)
block loop(lw:readbuf,lo:mutbuf,lws:mutbuf,ln:u64,li:u64,lc:u64)
  next:u64 = call(lw,li) {"function":"raw_decode_f6"}
  more:bool = compare.lt(next,ln)
  branch more next_token(lw,lo,lws,ln,next,lc) stream_done(lw,lc)
block next_token(tw:readbuf,to:mutbuf,tws:mutbuf,tn:u64,ti:u64,tc:u64)
  at:usize = int.cast(ti) {"mode":"wrap"}
  byte:u8 = buffer.load(tw,at)
  comma:u8 = const() {"value":44}
  colon:u8 = const() {"value":58}
  oa:u8 = const() {"value":91}
  ca:u8 = const() {"value":93}
  oo:u8 = const() {"value":123}
  co:u8 = const() {"value":125}
  quote:u8 = const() {"value":34}
  p0:bool = compare.eq(byte,comma)
  p1:bool = compare.eq(byte,colon)
  p2:bool = compare.eq(byte,oa)
  p3:bool = compare.eq(byte,ca)
  p4:bool = compare.eq(byte,oo)
  p5:bool = compare.eq(byte,co)
  p01:bool = bool.or(p0,p1)
  p23:bool = bool.or(p2,p3)
  p45:bool = bool.or(p4,p5)
  p0123:bool = bool.or(p01,p23)
  punctuation:bool = bool.or(p0123,p45)
  is_string:bool = compare.eq(byte,quote)
  branch punctuation punct(tw,to,tws,tn,ti,tc) not_punct(tw,to,tws,tn,ti,tc,byte,is_string)
block punct(pw:readbuf,po:mutbuf,pws:mutbuf,pn:u64,pi:u64,pc:u64)
  one_p:u64 = const() {"value":1}
  after_p:u64 = int.add.wrap(pi,one_p)
  jump add_cost(pw,po,pws,pn,after_p,pc,one_p)
block not_punct(nw:readbuf,no:mutbuf,nws:mutbuf,nn:u64,ni:u64,nc:u64,nb:u8,ns:bool)
  branch ns string_token(nw,no,nws,nn,ni,nc) atom_token(nw,no,nws,nn,ni,nc,nb)
block string_token(sw:readbuf,so:mutbuf,sws:mutbuf,sn:u64,si:u64,sc:u64)
  after_s:u64,cost_s:u64 = call(sw,si) {"function":"stream_string_cost"}
  bad_s:u64 = const() {"value":18446744073709551615}
  cost_ok:bool = compare.ne(cost_s,bad_s)
  forward_s:bool = compare.gt(after_s,si)
  fits_s:bool = compare.le(after_s,sn)
  aok:bool = bool.and(cost_ok,forward_s)
  all_ok:bool = bool.and(aok,fits_s)
  branch all_ok add_cost(sw,so,sws,sn,after_s,sc,cost_s) stream_invalid(sw)
block atom_token(aw:readbuf,ao:mutbuf,aws:mutbuf,an:u64,ai:u64,ac:u64,ab:u8)
  after_a:u64 = call(aw,ai) {"function":"raw_decode_f7"}
  forward_a:bool = compare.gt(after_a,ai)
  fits_a:bool = compare.le(after_a,an)
  good_a:bool = bool.and(forward_a,fits_a)
  branch good_a atom_kind(aw,ao,aws,an,ai,after_a,ac,ab) stream_invalid(aw)
block atom_kind(kw:readbuf,ko:mutbuf,kws:mutbuf,kn:u64,ki:u64,ke:u64,kc:u64,kb:u8)
  lit_n:u8 = const() {"value":110}
  lit_t:u8 = const() {"value":116}
  lit_f:u8 = const() {"value":102}
  m_n:bool = compare.eq(kb,lit_n)
  m_t:bool = compare.eq(kb,lit_t)
  m_f:bool = compare.eq(kb,lit_f)
  nt:bool = bool.or(m_n,m_t)
  literal:bool = bool.or(nt,m_f)
  atom_len:u64 = int.sub.wrap(ke,ki)
  branch literal add_cost(kw,ko,kws,kn,ke,kc,atom_len) numeric_token(kw,ko,kws,kn,ki,ke,kc,atom_len)
block numeric_token(uw:readbuf,uo:mutbuf,uws:mutbuf,un:u64,ui:u64,ue:u64,uc:u64,ul:u64)
  cost_u:u64 = call(uw,ui,ul,uo,uws) {"function":"stream_number_size"}
  ubad:u64 = const() {"value":18446744073709551615}
  valid_u:bool = compare.ne(cost_u,ubad)
  branch valid_u add_cost(uw,uo,uws,un,ue,uc,cost_u) stream_invalid(uw)
block add_cost(cw:readbuf,co_:mutbuf,cws:mutbuf,cn:u64,ci:u64,cc:u64,cd:u64)
  next_total:u64 = int.add.wrap(cc,cd)
  ceiling:u64 = const() {"value":4294967294}
  bounded:bool = compare.le(next_total,ceiling)
  branch bounded loop(cw,co_,cws,cn,ci,next_total) stream_invalid(cw)
block stream_done(dw:readbuf,dc:u64)
  result:u32 = int.cast(dc) {"mode":"wrap"}
  ret(result)
block stream_invalid(xw:readbuf)
  bad:u32 = const() {"value":4294967295}
  ret(bad)
end
fn json_raw_stream_size(wire:readbuf,arena:mutbuf,decodework:mutbuf,numericout:mutbuf,numericwork:mutbuf) -> (u32) effects(read,write,trap) entry(entry)
block entry(wire:readbuf,arena:mutbuf,decodework:mutbuf,numericout:mutbuf,numericwork:mutbuf)
  alen:usize = buffer.len(arena)
  amin:usize = const() {"value":128}
  aok:bool = compare.ge(alen,amin)
  dlen:usize = buffer.len(decodework)
  dmin:usize = const() {"value":1712}
  dok:bool = compare.ge(dlen,dmin)
  nolen:usize = buffer.len(numericout)
  nomin:usize = const() {"value":8}
  nook:bool = compare.ge(nolen,nomin)
  nwlen:usize = buffer.len(numericwork)
  nwmin:usize = const() {"value":4096}
  nwok:bool = compare.ge(nwlen,nwmin)
  adok:bool = bool.and(aok,dok)
  nnok:bool = bool.and(nook,nwok)
  all_ok:bool = bool.and(adok,nnok)
  branch all_ok prepare(wire,arena,decodework,numericout,numericwork) invalid(wire)
block prepare(pw:readbuf,pa:mutbuf,pdw:mutbuf,pno:mutbuf,pnw:mutbuf)
  off48:usize = const() {"value":48}
  off56:usize = const() {"value":56}
  max_nodes:u64 = const() {"value":4096}
  max_depth:u64 = const() {"value":32}
  _ = buffer.store.u64.le(pa,off48,max_nodes)
  _ = buffer.store.u64.le(pa,off56,max_depth)
  status:u32 = call(pw,pdw,pa) {"function":"raw_decode_f5"}
  zero_status:u32 = const() {"value":0}
  passed:bool = compare.eq(status,zero_status)
  branch passed capacity(pw,pa,pno,pnw) invalid(pw)
block capacity(cw:readbuf,ca:mutbuf,cno:mutbuf,cnw:mutbuf)
  off64:usize = const() {"value":64}
  count:u64 = buffer.load.u64.le(ca,off64)
  stride:u64 = const() {"value":56}
  header:u64 = const() {"value":64}
  row_bytes:u64 = int.mul.wrap(count,stride)
  base:u64 = int.add.wrap(header,row_bytes)
  wire_length:usize = buffer.len(cw)
  wire_n:u64 = int.cast(wire_length) {"mode":"wrap"}
  required:u64 = int.add.wrap(base,wire_n)
  arena_len:usize = buffer.len(ca)
  arena_cap:u64 = int.cast(arena_len) {"mode":"wrap"}
  enough:bool = compare.ge(arena_cap,required)
  branch enough stream(cw,cno,cnw) invalid(cw)
block stream(sw:readbuf,sno:mutbuf,snw:mutbuf)
  answer:u32 = call(sw,sno,snw) {"function":"stream_size_validated"}
  ret(answer)
block invalid(iw:readbuf)
  bad:u32 = const() {"value":4294967295}
  ret(bad)
end
'''
OUT.write_text(s)
