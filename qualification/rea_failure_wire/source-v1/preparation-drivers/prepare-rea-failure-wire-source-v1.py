# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Static author preparation only. No native product is executed."""
from pathlib import Path
import ast,hashlib,json,os,stat,subprocess,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5");S=B/"source"
H=Path("/Users/qianqi/work/hia-runtime-final-integration-20261128-2ac5/pinned-hepta-d3e2")
Q=B/"qualification/rea-failure-wire-source-preparation-v1"
os.umask(0o077);Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_bytes(Path(__file__).read_bytes())
SHA=lambda b:hashlib.sha256(b).hexdigest()
def identity(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def capture(p):
 first=p.lstat();assert stat.S_ISREG(first.st_mode)and first.st_nlink==1,str(p)
 raw=p.read_bytes();assert len(raw)==first.st_size and identity(p.lstat())==identity(first)
 return raw,{"bytes":len(raw),"sha256":SHA(raw),"mode":stat.S_IMODE(first.st_mode),"identity":identity(first)}
def write(p,raw):
 p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 with p.open("xb")as f:f.write(raw)
 assert p.read_bytes()==raw
def save(p,v):write(p,(json.dumps(v,sort_keys=True,indent=2)+"\n").encode())
started=time.monotonic();result={};inputs={};commands=[]
try:
 assert subprocess.check_output(["git","rev-parse","HEAD"],cwd=S,text=True).strip()=="1893ec538142994bcef28077e9bcaa71bf7c8d35"
 core,pin=capture(B/"rea-failure-wire-semantic-core-v1.py.txt");assert pin["sha256"]=="260df76ba469574f8c5759018e050ba5c9b7bcdd62b06a61f34dc407f4432293";inputs[str(B/"rea-failure-wire-semantic-core-v1.py.txt")]=pin
 original,pin=capture(S/"scripts/rea_elf_input_source.py.txt");assert pin["sha256"]=="7ecacc2a7cd1378f0afe7b4fab99c77fceabfb013757130de296c6a507aceead";inputs[str(S/"scripts/rea_elf_input_source.py.txt")]=pin
 text=original.decode();tree=ast.parse(text)
 names=["load","get","put","reserved","zero_ack","bad","node_ok","span","resolve","key_name","number_ack","hex_digit"]
 by_name={n.name:n for n in tree.body if isinstance(n,ast.FunctionDef)}
 helpers="\n\n".join(ast.get_source_segment(text,by_name[n])for n in names)+"\n"
 body=core+b"\n"+helpers.encode()
 parsed=ast.parse(body);new_names={n.name:n for n in parsed.body if isinstance(n,ast.FunctionDef)}
 assert len(new_names)==len([n for n in parsed.body if isinstance(n,ast.FunctionDef)])
 for name in names:assert ast.dump(new_names[name],include_attributes=False)==ast.dump(by_name[name],include_attributes=False)
 write(S/"scripts/rea_failure_wire_source.py.txt",body)
 O=S/"authoring/rea_failure_wire_v1/originals";O.mkdir(mode=0o700,parents=True,exist_ok=False)
 references=[
  (S/"authoring/rea_elf_input_v1/originals/rea_contract.rs.txt","rea_contract.rs.txt","9c8a0d503d6c90b281f6667a52fca7349b01fb1f8dc5eab281a7f65750fd319b"),
  (S/"src/mcp/rea_contract_error_order.rs","rea_contract_error_order.rs.txt","71e135c8de4f6d5c8e1e9d98d30a7d8cdca0a0a2f9c601ca027eec72fe8692cc"),
  (S/"src/mcp/rea_response_encoding.rs","rea_response_encoding.rs.txt","b3761fc1e6ba87ced2e49fc7a077e8437d3b97b0f66f0bdf6260f351557a5531"),
  (S/"authoring/rea_elf_input_v1/originals/rea_js_number.hepta.txt","rea_js_number.hepta.txt","a5aacbce6e941acdfc2b34ebafaca2e75889e4d18368e166458c43b358d7fdb4"),
  (S/"scripts/rea_elf_input_source.py.txt","rea_elf_input_source.py.txt.txt","7ecacc2a7cd1378f0afe7b4fab99c77fceabfb013757130de296c6a507aceead")]
 rows=[]
 for source,name,digest in references:
  raw,pin=capture(source);assert pin["sha256"]==digest;inputs[str(source)]=pin
  write(O/name,raw);rows.append({"path":(O/name).relative_to(S).as_posix(),"bytes":len(raw),"sha256":digest,"upstream_source":str(source)})
 flags={"native_execution":False,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
 manifest={"schema":"hepta.runtime.rea-failure-wire-original-source-manifest.v1","files":rows,
  "original_runtime_commit":"abc9ecb95ee9538518ec3f36c47b881974107021",
  "numeric_dependency_sha256":"a5aacbce6e941acdfc2b34ebafaca2e75889e4d18368e166458c43b358d7fdb4",**flags}
 save(O/"source-manifest.json",manifest)
 save(Q/"mechanical-helper-relations.json",{"source_sha256":SHA(original),"destination_sha256":SHA(body),"whole_function_ast_equal":names,"functions":len(new_names),**flags})
 save(Q/"source-inputs.json",inputs)
 command=["/opt/homebrew/bin/python3.14","-I","-B",str(S/"scripts/author_rea_failure_wire.py"),
          "--hepta",str(H),"--runtime",str(S),"--output",str(Q/"author")]
 before=time.monotonic()
 with(Q/"author.stdout").open("xb")as out,(Q/"author.stderr").open("xb")as err:
  p=subprocess.run(command,stdout=out,stderr=err,timeout=120)
 commands.append({"argv":command,"exit":p.returncode,"elapsed":time.monotonic()-before})
 assert p.returncode==0,"static author failed"
 for path,pin in inputs.items():assert capture(Path(path))[1]==pin
 result={"state":"PASS_SOURCE_AUTHOR_ONLY","commands":commands,"source_bytes":len(body),
  "source_sha256":SHA(body),"native_source":capture(S/"native/rea_failure_wire.hepta")[1],
  "whole_function_ast_equal":names,"elapsed":time.monotonic()-started,**flags}
except BaseException:
 result={"state":"FAIL","commands":commands,"traceback":traceback.format_exc(),"elapsed":time.monotonic()-started,
  "native_execution":False,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
