from pathlib import Path
import ast,sys
CORE,BASE,QUARTER,OUT=map(Path,sys.argv[1:5]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import render_assembly,assemble_program
from tools.generate_hia_selfhost import Builder,total_scalar_functions
s=BASE.read_text();q=QUARTER.read_text();s+=q[q.index('fn fast_quarter_size('):]
doc=assemble_program(s.encode()).as_dict();doc['module']='json_canonical_staged_quarter_application'
source='''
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
    fast = widen(fast_quarter_size(s, start, size))
    if fast != 0:
        if fast > size:
            return 1
        q = 0
        while q < fast:
            append_byte(o, w, byte(s, start + q))
            q = q + 1
        return 0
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
node=ast.parse(source).body[0];names={'write_number':'canon_f7'};types={'write_number':([a.annotation.id for a in node.args.args],node.returns.id)}
external={'get':('raw_decode_f13',['mutbuf','u64'],'u64'),'widen':('raw_decode_f1',['u64'],'u64'),'json_number_kind_span':('json_number_kind_span',['readbuf','u64','u64'],'u32'),'span_decimal_f0':('span_decimal_f0',['readbuf','mutbuf','mutbuf','u64','u64'],'u32'),'json_finite_format':('json_finite_format',['u64','mutbuf'],'u32'),'append_byte':('canon_f1',['mutbuf','mutbuf','u64'],'u64'),'fast_quarter_size':('fast_quarter_size',['readbuf','u64','u64'],'u32')}
for n,(symbol,params,ret) in external.items():names[n]=symbol;types[n]=(params,ret)
b=Builder(node,names,types,total_scalar_functions([node]));b.statements(node.body)
f={'name':'canon_f7','params':[b.param(v) for v in b.params],'returns':[b.returns],'effects':['read','write','trap'],'entry':'b0','blocks':b.blocks}
assert sum(x['name']=='canon_f7' for x in doc['functions'])==1;doc['functions']=[f if x['name']=='canon_f7' else x for x in doc['functions']]
OUT.write_text(render_assembly(doc));print(assemble_program(OUT.read_bytes()).sha256)
