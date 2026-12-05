from pathlib import Path
import ast,collections,hashlib,json,shutil,sys,types
root=Path("/home/alex/HeptaRuntimeTasks/hia-r11-reader-composition-source-a0c846c577cc-v2")
path=root/"runtime-bytes-root-review/before/scripts/hia_native_rust_pipeline.py"
raw=path.read_bytes()
pin={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
assert pin["git_blob"]=="2e719ae0470debd3d147e9dc86d70f8db5b4b046"
tree=ast.parse(raw)
code=compile(raw,str(path),"exec",dont_inherit=True,optimize=0)
rows=[{"name":x.co_name,"qualname":x.co_qualname,"firstlineno":x.co_firstlineno,"filename":x.co_filename} for x in code.co_consts if type(x) is types.CodeType]
counts=collections.Counter(r["name"] for r in rows)
report={"scope":"data-only compile; no compiled project code executed","python":sys.version,"source":pin,"ast_functions":[{"name":x.name,"lineno":x.lineno} for x in tree.body if isinstance(x,(ast.FunctionDef,ast.AsyncFunctionDef))],"code_objects":rows,"duplicates":{k:v for k,v in counts.items() if v>1},"interpreters":{s:shutil.which(s) for s in ("python3.12","python3.13","python3.14","uv","docker","podman")}}
out=root/"python-compile-identity-diagnostic.json"
with out.open("x") as f:json.dump(report,f,sort_keys=True,indent=2);f.write("\n")
print(json.dumps(report,sort_keys=True))
