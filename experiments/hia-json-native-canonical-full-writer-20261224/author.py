"""Separate full-Value canonical writer from exact earlier native source helpers."""
import ast,sys
from pathlib import Path
CORE,RAW,FORMAT_SUFFIX,OUT=map(Path,sys.argv[1:5]);sys.path.insert(0,str(CORE.resolve()))
from tools.generate_hia_json_canonical import SOURCE
from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
from hepta.hia_agent_assembly import render_assembly,assemble_program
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
new='''def canonical_json(s:readbuf, o:mutbuf, w:mutbuf, dw:mutbuf, no:mutbuf, nw:mutbuf) -> u32:
    if length(no) < 24:
        return 4294967295
    expected = widen(json_raw_full_size(s, w, dw, no, nw))
    if expected == 4294967295 or length(o) < expected:
        return 4294967295
    put(w, 56, 0)'''
assert SOURCE.count(old)==1;s=SOURCE.replace(old,new)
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
old='    return get(w, 56)\n\ndef append_byte'
new='    if get(w, 56) != expected:\n        return 4294967295\n    return expected\n\ndef append_byte'
assert s.count(old)==1;s=s.replace(old,new)
s+='''
def write_number(s:readbuf, o:mutbuf, w:mutbuf, no:mutbuf, nw:mutbuf, start:u64, size:u64) -> u64:
    kind = widen(json_number_kind_span(s, start, size))
    if kind <= 1:
        i = 0
        while i < size:
            append_byte(o, w, byte(s, start + i))
            i = i + 1
        return 0
    if kind != 2:
        return 1
    status = widen(span_decimal_f0(s, no, nw, start, size))
    if status != 8:
        return 1
    bits = get(no, 0)
    length_written = widen(json_finite_format(bits, no))
    if length_written > 24 or length_written == 0:
        return 1
    j = 0
    while j < length_written:
        append_byte(o, w, byte(no, j))
        j = j + 1
    return 0
'''
orig_nodes={n.name:ast.dump(n,include_attributes=False) for n in ast.parse(SOURCE).body};nodes=ast.parse(s).body
assert {n.name for n in nodes if n.name in orig_nodes and ast.dump(n,include_attributes=False)!=orig_nodes[n.name]}=={'canonical_json'}
names={node.name:'canon_f'+str(i) for i,node in enumerate(nodes)}
types={node.name:([a.annotation.id for a in node.args.args],node.returns.id) for node in nodes}
external={'get':('raw_decode_f13',['mutbuf','u64'],'u64'),'put':('raw_decode_f14',['mutbuf','u64','u64'],'u64'),'widen':('raw_decode_f1',['u64'],'u64'),'json_raw_full_size':('json_raw_full_size',['readbuf','mutbuf','mutbuf','mutbuf','mutbuf'],'u32'),'json_number_kind_span':('json_number_kind_span',['readbuf','u64','u64'],'u32'),'span_decimal_f0':('span_decimal_f0',['readbuf','mutbuf','mutbuf','u64','u64'],'u32'),'json_finite_format':('json_finite_format',['u64','mutbuf'],'u32')}
for n,(symbol,params,ret) in external.items():names[n]=symbol;types[n]=(params,ret)
total=total_scalar_functions(nodes);functions=[]
for n in nodes:
 b=Builder(n,names,types,total);b.statements(n.body);functions.append({'name':names[n.name],'params':[b.param(v) for v in b.params],'returns':[b.returns],'effects':['read','write','trap'],'entry':'b0','blocks':b.blocks})
# Render canonical author subset without standalone verification: the exact
# original external source functions are composed into the canonical program.
raw=assemble_program(RAW.read_bytes()).as_dict()
# Writer suffix uses the exact existing 24 finite functions already present.
fulltext=RAW.read_text()+FORMAT_SUFFIX.read_text()
combined=assemble_program(fulltext.encode()).as_dict()
combined['module']='json_canonical_full_value_application'
combined['functions']+=functions
# Compact only original author generated canonical functions together with
# the already canonical existing source; no owner/ABI/validator changes.
# Builder output is already proper Core; existing renderer verifies full merged document.
OUT.write_text(render_assembly(combined));print('Core',assemble_program(OUT.read_bytes()).sha256)
