"""Separate new data format. Original strict integer-only preflight is untouched."""
import ast,hashlib,sys
from pathlib import Path
CORE,OUT=map(Path,sys.argv[1:3]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import render_assembly,assemble_program
from tools.generate_hia_json_decode import source_program
from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
original=source_program()
old='''    if ch == 48:
        return index + 1
    going = True
    while going and index < size:
        ch = byte(s, index)
        if ch >= 48 and ch <= 57:
            index = index + 1
        else:
            going = False
    return index

def string_token'''
new='''    if ch == 48:
        index = index + 1
    else:
        going = True
        while going and index < size:
            ch = byte(s, index)
            if ch >= 48 and ch <= 57:
                index = index + 1
            else:
                going = False
    if index < size:
        if byte(s, index) == 46:
            index = index + 1
            if index >= size:
                return 4294967295
            ch = byte(s, index)
            if ch < 48 or ch > 57:
                return 4294967295
            going = True
            while going and index < size:
                ch = byte(s, index)
                if ch >= 48 and ch <= 57:
                    index = index + 1
                else:
                    going = False
    if index < size:
        ch = byte(s, index)
        if ch == 101 or ch == 69:
            index = index + 1
            if index >= size:
                return 4294967295
            ch = byte(s, index)
            if ch == 43 or ch == 45:
                index = index + 1
            if index >= size:
                return 4294967295
            ch = byte(s, index)
            if ch < 48 or ch > 57:
                return 4294967295
            going = True
            while going and index < size:
                ch = byte(s, index)
                if ch >= 48 and ch <= 57:
                    index = index + 1
                else:
                    going = False
    return index

def string_token'''
assert original.count(old)==1
extended=original.replace(old,new)
# New distinguishable wire profile; no original materializer admission change.
assert extended.count('put(o, 0, 5208772604367785521)')==1
extended=extended.replace('put(o, 0, 5208772604367785521)','put(o, 0, 5208772604367785522)')
assert extended.count('    put(o, 48, 1)\n    put(o, 56, 0)\n    return get(w, 72)')==1
extended=extended.replace('    put(o, 48, 1)\n    put(o, 56, 0)\n    return get(w, 72)','    put(o, 48, 2)\n    put(o, 56, 0)\n    return get(w, 72)')
orig_ast={n.name:ast.dump(n,include_attributes=False) for n in ast.parse(original).body}
nodes=ast.parse(extended).body
assert set(orig_ast)=={n.name for n in nodes}
assert {n.name for n in nodes if ast.dump(n,include_attributes=False)!=orig_ast[n.name]}=={'atom','decode_json'}
names={node.name:'f'+str(i) for i,node in enumerate(nodes)}
signatures={node.name:([a.annotation.id for a in node.args.args],node.returns.id) for node in nodes}
total=total_scalar_functions(nodes);functions=[]
for node in nodes:
 builder=Builder(node,names,signatures,total);builder.statements(node.body)
 functions.append({'name':names[node.name],'params':[builder.param(v) for v in builder.params],'returns':[builder.returns],'effects':['read','write','trap'],'entry':'b0','blocks':builder.blocks})
document=compact_authoring_cfg({'schema':'hepta.hia.program.v8','module':'json_full_number_lexeme_decode','functions':functions})
OUT.write_text(render_assembly(document));p=assemble_program(OUT.read_bytes());print('Core',p.sha256,'source',hashlib.sha256(OUT.read_bytes()).hexdigest(),'functions',len(functions))
