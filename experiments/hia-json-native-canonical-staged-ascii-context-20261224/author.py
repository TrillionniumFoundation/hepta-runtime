"""Separate private canonical ASCII word copy only; original scalar fallback untouched."""
from pathlib import Path
import sys
BASE,OUT=map(Path,sys.argv[1:3]);s=BASE.read_text()
s=s.replace('json_canonical_staged_quarter_application\n','json_canonical_staged_ascii_application\n',1)
old='  branch v12 b2(v7,v8,v9,v10,v11) b3(v7,v8,v9,v10,v11)'
new='''  branch v12 ascii_guard(v7,v8,v9,v10,v11) b3(v7,v8,v9,v10,v11)
block ascii_guard(ag_out:mutbuf,ag_arena:mutbuf,ag_start:u64,ag_size:u64,ag_i:u64)
  ag_rem:u64 = int.sub.wrap(ag_size,ag_i)
  ag_eight:u64 = const() {"value":8}
  ag_enough:bool = compare.ge(ag_rem,ag_eight)
  branch ag_enough ascii_check(ag_out,ag_arena,ag_start,ag_size,ag_i) b2(ag_out,ag_arena,ag_start,ag_size,ag_i)
block ascii_check(ac_out:mutbuf,ac_arena:mutbuf,ac_start:u64,ac_size:u64,ac_i:u64)
  ac_pos:u64 = int.add.wrap(ac_start,ac_i)
  ac_offset:usize = int.cast(ac_pos) {"mode":"wrap"}
  ac_word:u64 = buffer.load.u64.le(ac_arena,ac_offset)
  ac_high:u64 = const() {"value":9259542123273814144}
  ac_one:u64 = const() {"value":1}
  ac_two:u64 = const() {"value":2}
  ac_ones:u64 = const() {"value":72340172838076673}
  ac_quotes:u64 = const() {"value":2459565876494606882}
  ac_slashes:u64 = const() {"value":6655295901103053916}
  ac_shift1:u64 = int.shl.checked(ac_word,ac_one)
  ac_shift2:u64 = int.shl.checked(ac_word,ac_two)
  ac_top1:u64 = bit.or(ac_word,ac_shift1)
  ac_top2:u64 = bit.or(ac_top1,ac_shift2)
  ac_inv_top:u64 = bit.not(ac_top2)
  ac_controls:u64 = bit.and(ac_inv_top,ac_high)
  ac_qxor:u64 = bit.xor(ac_word,ac_quotes)
  ac_qminus:u64 = int.sub.wrap(ac_qxor,ac_ones)
  ac_qnot:u64 = bit.not(ac_qxor)
  ac_qmask:u64 = bit.and(ac_qminus,ac_qnot)
  ac_sxor:u64 = bit.xor(ac_word,ac_slashes)
  ac_sminus:u64 = int.sub.wrap(ac_sxor,ac_ones)
  ac_snot:u64 = bit.not(ac_sxor)
  ac_smask:u64 = bit.and(ac_sminus,ac_snot)
  ac_eqmask:u64 = bit.or(ac_qmask,ac_smask)
  ac_specials:u64 = bit.and(ac_eqmask,ac_high)
  ac_non_ascii:u64 = bit.and(ac_word,ac_high)
  ac_control_special:u64 = bit.or(ac_controls,ac_specials)
  ac_any_bad:u64 = bit.or(ac_control_special,ac_non_ascii)
  ac_zero:u64 = const() {"value":0}
  ac_clean:bool = compare.eq(ac_any_bad,ac_zero)
  branch ac_clean ascii_copy(ac_out,ac_arena,ac_start,ac_size,ac_i,ac_word) b2(ac_out,ac_arena,ac_start,ac_size,ac_i)
block ascii_copy(ap_out:mutbuf,ap_arena:mutbuf,ap_start:u64,ap_size:u64,ap_i:u64,ap_word:u64)
  ap_meta:usize = const() {"value":56}
  ap_cursor:u64 = buffer.load.u64.le(ap_arena,ap_meta)
  ap_pos:usize = int.cast(ap_cursor) {"mode":"wrap"}
  _ = buffer.store.u64.le(ap_out,ap_pos,ap_word)
  ap_eight:u64 = const() {"value":8}
  ap_next_cursor:u64 = int.add.wrap(ap_cursor,ap_eight)
  _ = buffer.store.u64.le(ap_arena,ap_meta,ap_next_cursor)
  ap_next:u64 = int.add.wrap(ap_i,ap_eight)
  jump b1(ap_out,ap_arena,ap_start,ap_size,ap_next)'''
a=s.index('fn canon_f3(');b=s.index('fn canon_f4(',a);body=s[a:b];assert body.count(old)==1;s=s[:a]+body.replace(old,new)+s[b:];OUT.write_text(s)
