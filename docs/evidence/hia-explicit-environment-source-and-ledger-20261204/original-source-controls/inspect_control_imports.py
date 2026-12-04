from pathlib import Path
import ast,json,sys
r=Path('/workspace/scratch/b1359c98bba6/runtime-environment-source-map-20261204-b1359-v1/source')
meta=json.loads(Path('/home/hia-runtime-8ae-control-inputs-20261204-b1359-v1/selected-python.json').read_text())
known={Path(x['path']).stem:x for x in meta['files']}
missing={};unknown=set();queue=[r/'scripts/qualify_hia_runtime_native.py'];seen=set()
class Imports(ast.NodeVisitor):
 def __init__(self):self.found=set()
 def visit_FunctionDef(self,n):pass
 def visit_AsyncFunctionDef(self,n):pass
 def visit_ClassDef(self,n):pass
 def visit_Import(self,n):
  for a in n.names:self.found.add(a.name.split('.')[0])
 def visit_ImportFrom(self,n):
  if n.module and not n.level:self.found.add(n.module.split('.')[0])
while queue:
 p=queue.pop()
 if p in seen:continue
 seen.add(p);v=Imports();v.visit(ast.parse(p.read_text()))
 for name in v.found:
  candidate=next((z for z in (r/'scripts'/(name+'.py'),r/'tests/hia_native'/(name+'.py')) if z.is_file()),None)
  if candidate:queue.append(candidate)
  elif name in known:missing[name]=known[name]
  elif name not in sys.stdlib_module_names:unknown.add(name)
print(json.dumps({'source_files':len(seen),'missing':list(missing.values()),'other':sorted(unknown)}))
