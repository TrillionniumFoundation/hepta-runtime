"""Explicit bounded single-pass private staging writer; original source and gates unchanged."""
import ast,sys
from pathlib import Path
CORE,BASE,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from tools.generate_hia_json_canonical import SOURCE
from tools.generate_hia_selfhost import Builder,total_scalar_functions
from hepta.hia_agent_assembly import render_assembly,assemble_program
s=SOURCE[:SOURCE.index('\ndef append_byte(')]
old='''def canonical_json(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if length(w) < 128 or length(o) < 128 or length(o) < length(s):
        return 4294967293
    maximum = get(w, 48)
    maximum_depth = get(w, 56)
    put(o, 48, maximum)
    put(o, 56, maximum_depth)
    result = widen(decode_json(s, w, o))
    if result >= 4294967292:
        return result
    # The decoded arena lives in w. Its reserved header word is now a cursor;
    # no foreign object or buffer alias is involved in serialization.
    put(w, 56, 0)'''
new='''def canonical_stage(s:readbuf, o:mutbuf, w:mutbuf, dw:mutbuf, no:mutbuf, nw:mutbuf) -> u32:
    if length(s) > 43689 or length(w) < 128 or length(dw) < 1712 or length(no) < 24 or length(nw) < 4096:
        return 4294967295
    bound = length(s) * 24 + 24
    if length(o) < bound:
        return 4294967295
    put(dw, 48, 4096)
    put(dw, 56, 32)
    result = widen(decode_json(s, w, dw))
    if result >= 4294967292 or result < 64 or result > length(w):
        return 4294967295
    put(w, 56, 0)'''
assert s.count(old)==1;s=s.replace(old,new)
old='''                if kind == 3 and size == 2 and byte(s, start) == 45 and byte(s, start + 1) == 48:
                    append_byte(o, w, 48)
                else:
                    i = 0
                    while i < size:
                        append_byte(o, w, byte(s, start + i))
                        i = i + 1'''
new='''                if kind == 3:
                    if write_number(s, o, w, no, nw, start, size) != 0:
                        return 4294967295
                else:
                    i = 0
                    while i < size:
                        append_byte(o, w, byte(s, start + i))
                        i = i + 1'''
assert s.count(old)==1;s=s.replace(old,new)
assert s.count('    return get(w, 56)')==1
s=s.replace('    return get(w, 56)','    written = get(w, 56)\n    if written > bound:\n        return 4294967295\n    return written')
node=ast.parse(s).body[0];names={'canonical_stage':'canonical_stage'}
types={'canonical_stage':([a.annotation.id for a in node.args.args],node.returns.id)}
external={'get':('raw_decode_f13',['mutbuf','u64'],'u64'),'put':('raw_decode_f14',['mutbuf','u64','u64'],'u64'),'widen':('raw_decode_f1',['u64'],'u64'),'decode_json':('raw_decode_f0',['readbuf','mutbuf','mutbuf'],'u32'),'append_byte':('canon_f1',['mutbuf','mutbuf','u64'],'u64'),'append_string':('canon_f3',['mutbuf','mutbuf','u64','u64'],'u64'),'sort_object':('canon_f6',['mutbuf','u64'],'u64'),'write_number':('canon_f7',['readbuf','mutbuf','mutbuf','mutbuf','mutbuf','u64','u64'],'u64')}
for n,(symbol,params,ret) in external.items():names[n]=symbol;types[n]=(params,ret)
b=Builder(node,names,types,total_scalar_functions([node]));b.statements(node.body)
f={'name':'canonical_stage','params':[b.param(v) for v in b.params],'returns':[b.returns],'effects':['read','write','trap'],'entry':'b0','blocks':b.blocks}
doc=assemble_program(BASE.read_bytes()).as_dict();doc['module']='json_canonical_staged_application';doc['functions'].append(f)
s=render_assembly(doc)
s+='''
fn json_canonical_staged(wire:readbuf,output:mutbuf,stage:mutbuf,arena:mutbuf,decodework:mutbuf,numericout:mutbuf,numericwork:mutbuf) -> (u32) effects(read,write,trap) entry(entry)
block entry(wire:readbuf,output:mutbuf,stage:mutbuf,arena:mutbuf,decodework:mutbuf,numericout:mutbuf,numericwork:mutbuf)
  status:u32 = call(wire,stage,arena,decodework,numericout,numericwork) {"function":"canonical_stage"}
  failure:u32 = const() {"value":4294967295}
  good:bool = compare.ne(status,failure)
  written:u64 = int.cast(status) {"mode":"wrap"}
  out_bytes:usize = buffer.len(output)
  out_len:u64 = int.cast(out_bytes) {"mode":"wrap"}
  fits:bool = compare.le(written,out_len)
  stage_bytes:usize = buffer.len(stage)
  stage_len:u64 = int.cast(stage_bytes) {"mode":"wrap"}
  source_fits:bool = compare.le(written,stage_len)
  first_ok:bool = bool.and(good,fits)
  valid:bool = bool.and(first_ok,source_fits)
  z:u64 = const() {"value":0}
  branch valid copy_loop(output,stage,written,z) invalid(output)
block copy_loop(lo:mutbuf,ls:mutbuf,ln:u64,li:u64)
  more:bool = compare.lt(li,ln)
  branch more copy_check(lo,ls,ln,li) done(lo,ln)
block copy_check(co:mutbuf,cs:mutbuf,cn:u64,ci:u64)
  remaining:u64 = int.sub.wrap(cn,ci)
  eight:u64 = const() {"value":8}
  wide:bool = compare.ge(remaining,eight)
  branch wide copy_word(co,cs,cn,ci) copy_byte(co,cs,cn,ci)
block copy_word(wo:mutbuf,ws:mutbuf,wn:u64,wi:u64)
  at_word:usize = int.cast(wi) {"mode":"wrap"}
  word:u64 = buffer.load.u64.le(ws,at_word)
  _ = buffer.store.u64.le(wo,at_word,word)
  step8:u64 = const() {"value":8}
  next8:u64 = int.add.wrap(wi,step8)
  jump copy_loop(wo,ws,wn,next8)
block copy_byte(bo:mutbuf,bs:mutbuf,bn:u64,bi:u64)
  at_byte:usize = int.cast(bi) {"mode":"wrap"}
  byte:u8 = buffer.load(bs,at_byte)
  _ = buffer.store(bo,at_byte,byte)
  step1:u64 = const() {"value":1}
  next1:u64 = int.add.wrap(bi,step1)
  jump copy_loop(bo,bs,bn,next1)
block done(do_:mutbuf,dn:u64)
  result:u32 = int.cast(dn) {"mode":"wrap"}
  ret(result)
block invalid(io:mutbuf)
  bad:u32 = const() {"value":4294967295}
  ret(bad)
end
'''
OUT.write_text(s);print(assemble_program(OUT.read_bytes()).sha256)
