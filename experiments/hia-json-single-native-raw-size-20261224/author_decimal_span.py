"""Explicit application span variant; original decimal converter untouched."""
import ast,sys,hashlib
from pathlib import Path
CORE,OUT=map(Path,sys.argv[1:3]);sys.path.insert(0,str(CORE.resolve()))
from tools.generate_hia_agent_binary64 import SOURCE
from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
from hepta.hia_agent_assembly import assemble_program,render_assembly
old='def convert(s:readbuf, o:mutbuf, w:mutbuf) -> u32:\n    n = length(s)'
new='def convert(s:readbuf, o:mutbuf, w:mutbuf, start:u64, n:u64) -> u32:\n    total = length(s)\n    if start > total or n > total - start:\n        return 4294967295'
assert SOURCE.count(old)==1
text=SOURCE.replace(old,new)
assert text.count('byte(s, 0)')==1;text=text.replace('byte(s, 0)','byte(s, start)')
assert text.count('byte(s, index)')==10;text=text.replace('byte(s, index)','byte(s, start + index)')
orig={n.name:ast.dump(n,include_attributes=False) for n in ast.parse(SOURCE).body};nodes=ast.parse(text).body
assert {n.name for n in nodes if ast.dump(n,include_attributes=False)!=orig[n.name]}=={'convert'}
names={n.name:'f'+str(i) for i,n in enumerate(nodes)};sig={n.name:([a.annotation.id for a in n.args.args],n.returns.id) for n in nodes};total=total_scalar_functions(nodes);fs=[]
for n in nodes:
 b=Builder(n,names,sig,total);b.statements(n.body);fs.append({'name':names[n.name],'params':[b.param(v) for v in b.params],'returns':[b.returns],'effects':['read','write','trap'],'entry':'b0','blocks':b.blocks})
doc=compact_authoring_cfg({'schema':'hepta.hia.program.v8','module':'agent_binary64_span','functions':fs});OUT.write_text(render_assembly(doc))
p=assemble_program(OUT.read_bytes());print(p.sha256,hashlib.sha256(OUT.read_bytes()).hexdigest())
