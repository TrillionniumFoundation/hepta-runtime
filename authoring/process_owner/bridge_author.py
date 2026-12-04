#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the general-process durable controller from complete original HIA sources.

This successor's first physical qualification is process_start. The independent
original bridge remains byte-for-byte intact. No Python author runs in its ELF.
"""
from pathlib import Path
import argparse,ast,copy,hashlib,importlib,json,os,struct,subprocess,sys,tempfile
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
F3_COMMIT="0a352be3d9c64eccb9ab7c27c99052bf7899556f"
F3_TREE="19ee4a9f7e9766a0c6c44bf3350a14a4abdd40c3"
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
JSON=lambda v:(json.dumps(v,indent=2,sort_keys=True)+"\n").encode()
def one(source,before,after):
 assert source.count(before)==1,(before[:100],source.count(before))
 return source.replace(before,after,1)
def fn(source,name,change):
 nodes=[n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name==name]
 assert len(nodes)==1,name
 old=ast.get_source_segment(source,nodes[0]);new=change(old);ast.parse(new)
 return one(source,old,new)
def append_functions(source,fragment):
 old={n.name for n in ast.parse(source).body if isinstance(n,ast.FunctionDef)}
 extra=[n for n in ast.parse(fragment).body if isinstance(n,ast.FunctionDef)]
 for n in extra:
  text=ast.get_source_segment(fragment,n)
  if n.name in old:source=fn(source,n.name,lambda unused:text)
  else:source+="\n"+text+"\n"
 return source
def template(path,roles):
 with tempfile.TemporaryDirectory(prefix="process-bridge-author-") as tmp:
  obj=Path(tmp)/"code.o";raw=Path(tmp)/"code.bin"
  subprocess.run(["as","--64",str(path),"-o",str(obj)],check=True,capture_output=True)
  assert "R_X86_64" not in subprocess.check_output(["objdump","-r",str(obj)],text=True)
  subprocess.run(["objcopy","-O","binary","-j",".text",str(obj),str(raw)],check=True,capture_output=True)
  symbols={name:int(address,16) for address,_,name in (v.split() for v in subprocess.check_output(["nm","-n",str(obj)],text=True).splitlines())}
  assert symbols["_start"]==0;body=raw.read_bytes()
 head=(b"\x7fELF\x02\x01\x01"+bytes(9)+struct.pack("<HHIQQQIHHHHHH",2,62,1,0x4000b0,64,0,0,64,56,2,0,0,0)+struct.pack("<IIQQQQQQ",1,5,0,0x400000,0x400000,0,0,4096)+struct.pack("<IIQQQQQQ",0x6474e551,6,0,0,0,0,0,16))
 return head+body,{name:176+symbols["mcp_job_bridge_"+name+"_hole"] for name in roles}
def mechanical(original):
 changes=[]
 def change(old,new):
  nonlocal original
  assert original.count(old)==1,old
  changes.append({"before":old,"after":new});original=original.replace(old,new,1)
 change(".equ STATE_BYTES,268435456",".equ STATE_BYTES,1073741824")
 change(".equ INPUT_BYTES,4194304",".equ INPUT_BYTES,268435456")
 change("    sub rsp,160\n","    sub rsp,160\n    mov QWORD PTR [rsp+88],0\n    mov QWORD PTR [rsp+96],0\n")
 change("    cmp eax,7\n    je canonical_action\n","    cmp eax,7\n    je canonical_action\n    cmp eax,8\n    je projection_action\n    cmp eax,9\n    je scratch_resize_action\n")
 append="""
.global mcp_job_bridge_projection_hole
projection_action:
    xor ebx,ebx
projection_buffer:
    mov rax,[r14+rbx]
    mov rdx,[r14+rbx+8]
    cmp rax,STATE_BYTES
    jae invalid
    add rdx,rax
    jc invalid
    cmp rdx,STATE_BYTES
    ja invalid
    add rax,r15
    mov [rsp+rbx],rax
    add ebx,16
    cmp ebx,32
    jb projection_buffer
    mov rdi,[rsp]
    mov rsi,[r14+8]
    mov rdx,[rsp+16]
    mov rcx,[r14+24]
    mov r8,[rsp+88]
    mov r9,[rsp+96]
    .byte 0xe8
mcp_job_bridge_projection_hole: .long 0
    mov [r15+8],rax
    jmp advance
scratch_resize_action:
    mov rsi,[r14]
    test rsi,rsi
    jle invalid
    cmp rsi,[rsp+96]
    jbe invalid
    mov [rsp+104],rsi
    mov eax,9
    xor edi,edi
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    syscall
    cmp rax,-4095
    jae scratch_resize_failed
    mov [rsp+112],rax
    mov rdi,[rsp+88]
    test rdi,rdi
    jz scratch_resize_ready
    mov rsi,[rsp+96]
    mov eax,11
    syscall
    test rax,rax
    jnz scratch_discard_new
scratch_resize_ready:
    mov rax,[rsp+112]
    mov [rsp+88],rax
    mov rax,[rsp+104]
    mov [rsp+96],rax
    xor eax,eax
scratch_resize_failed:
    mov [r15+8],rax
    jmp advance
scratch_discard_new:
    mov [rsp+120],rax
    mov rdi,[rsp+112]
    mov rsi,[rsp+104]
    mov eax,11
    syscall
    mov rax,[rsp+120]
    jmp scratch_resize_failed
"""
 original+=append
 return original,changes,append
def inverse(before,after,old_aliases,new_aliases,render):
 old={f["name"]:f for f in before["functions"]};new={f["name"]:f for f in after["functions"]}
 old_names={v:k for k,v in old_aliases.items()};new_names={v:k for k,v in new_aliases.items()}
 saved={};retained={};restored=[]
 for f in before["functions"]:
  alias=old_names[f["name"]];destination=new_aliases.get(alias)
  candidate=copy.deepcopy(new.get(destination))
  if candidate:
   candidate["name"]=f["name"]
   for block in candidate["blocks"]:
    for op in block["ops"]:
     if op["op"]=="call":
      logical=new_names.get(op["attrs"]["function"]);op["attrs"]["function"]=old_aliases.get(logical,"not-in-predecessor")
  if candidate==f:retained[f["name"]]=destination;restored.append(candidate)
  else:saved[f["name"]]=f;restored.append(copy.deepcopy(f))
 doc=dict(schema=before["schema"],module=before["module"],functions=restored)
 assert doc==before
 return dict(retained_function_mapping=retained,changed_or_unreachable_predecessor_functions=saved,whole_prior_inverse_ast_exact=True,whole_prior_inverse_bytes=PIN(render(doc).encode()))
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 def git(*args):return subprocess.check_output(["git","--no-replace-objects","-C",str(h),*args]).strip().decode()
 assert git("rev-parse","HEAD")==F3_COMMIT and git("rev-parse","HEAD^{tree}")==F3_TREE
 for name,m in list(sys.modules.items()):
  if name=="hepta" or name.startswith(("hepta.","tools.")):
   path=getattr(m,"__file__",None);assert path is None or Path(path).resolve().is_relative_to(h)
 sys.path.insert(0,str(h))
 from tools import generate_hia_mcp_job_bridge as bridge
 from tools import generate_hia_mcp_job_bridge_common as common
 from hepta.hia_agent_assembly import render_assembly
 originals={};modules={};sources={}
 for role in bridge.COMPONENTS:
  m=importlib.import_module("tools.generate_hia_mcp_job_bridge_"+role);modules[role]=m
  text=m.source();path=h/"examples/hia_bootstrap"/("mcp_job_bridge_"+role+".hepta");raw=path.read_bytes()
  assert render_assembly(bridge.document(text,"mcp_job_bridge_"+role)).encode()==raw,role
  originals[role]=(text,raw)
 old_json=bridge.json_source();old_packer=bridge.packer_source()
 for role,text in [("json",old_json),("packer",old_packer)]:
  raw=(h/"examples/hia_bootstrap"/("mcp_job_bridge_"+role+".hepta")).read_bytes()
  assert render_assembly(bridge.document(text,"mcp_job_bridge_"+role)).encode()==raw
  originals[role]=(text,raw)
 original_asm=(h/"tools/hia_mcp_job_bridge_syscalls.S").read_text()
 asm,asm_changes,asm_append=mechanical(original_asm)
 restoration=asm.removesuffix(asm_append)
 for c in reversed(asm_changes):restoration=one(restoration,c["after"],c["before"])
 assert restoration==original_asm
 (out/"process_bridge_syscalls.S").write_text(asm)
 constants=dict(STATE_BYTES=1073741824,INPUT_BYTES=268435456,INITIAL=268435456,
  PROJECTION_INPUT=536870912,PROJECTION_OUTPUT=805306368,PROJECTION_CAP=268435456,
  PROCESS_STATE=61440,PROCESS_RAW_LAUNCH=285212672,PROCESS_STATUS_RAW=301989888,PROCESS_STATUS_VALUE=318767104,
  PROJECTION_REQUEST=int.from_bytes(b"HPRXQ001","little"),POLICY_RESULT=int.from_bytes(b"HPRXR001","little"),
  PROJECTION_RESULT=int.from_bytes(b"HPRLP001","little"),BUSINESS_RESULT=int.from_bytes(b"HPRBR001","little"),
  BORROWED_LEASE_MAGIC=int.from_bytes(b"HIAOWN03","little"))
 common.C.update(constants)
 for i,name in enumerate(["p_env_keys","p_native_jobs","p_platform","p_nice","p_cpu","p_cwd_json","p_status"]):
  common.SLOT[name]=35008+i*16
 m=modules["bootstrap"]
 # HIAOWN03 explicitly inherits only the original pair and shared replay cache.
 # The original HIA path walker obtains the directory; lease_adoption binds it
 # to both borrowed lock inodes before any registry effect. Original OWN01/02
 # frames and their complete branches remain unchanged.
 m.SOURCE=one(m.SOURCE,"uint(s, 56) > 7","uint(s, 56) > 15")
 m.SOURCE=one(m.SOURCE,
  "    business = uint(s, 8)",
  "    if uint(s, 56) & 8 != 0 and uint(s, 56) & 6 != 6:\n        return 0\n    business = uint(s, 8)")
 m.SOURCE=one(m.SOURCE,
  "    lease = choose(uint(s, 56) & 2 != 0, choose(uint(s, 56) & 4 != 0, 40, 32), 0)",
  "    lease = choose(uint(s, 56) & 8 != 0, 32, choose(uint(s, 56) & 2 != 0, choose(uint(s, 56) & 4 != 0, 40, 32), 0))")
 m.SOURCE=one(m.SOURCE,
  "uint(s, 832) != choose(lease == 40, LEASE_CACHE_MAGIC, LEASE_MAGIC)",
  "uint(s, 832) != choose(uint(s, 56) & 8 != 0, BORROWED_LEASE_MAGIC, choose(lease == 40, LEASE_CACHE_MAGIC, LEASE_MAGIC))")
 m.SOURCE=one(m.SOURCE,
  "put(w, choose(index == 3, 272, 240 + index * 8), descriptor)",
  "put(w, choose(uint(s, 56) & 8 != 0, choose(index == 2, 272, 248 + index * 8), choose(index == 3, 272, 240 + index * 8)), descriptor)")
 m.SOURCE=one(m.SOURCE,
  "        put(w, 264, 1)",
  "        put(w, 264, 1)\n        put(w, 280, choose(uint(s, 56) & 8 != 0, 1, 0))")
 m.SOURCE=one(m.SOURCE,"get(w, INITIAL + 64) != 0","get(w, INITIAL + 64) != 1")
 m.SOURCE=one(m.SOURCE,"cap = choose(index < 5, 524288, choose(index == 5, 4096, 64))","cap = choose(index == 0, 8388608, choose(index == 1, 134217728, choose(index < 5, 524288, choose(index == 5, 4096, 64))))")
 # The normal source() binds this original business label. Only that exact word changes.
 base_boot=m.source();old=int.from_bytes(b"HIAMJB01","little");new=int.from_bytes(b"HPRJB001","little")
 base_boot=one(base_boot,str(old),str(new));sources["bootstrap"]=base_boot
 m=modules["provider"]
 m.SOURCE=append_functions(m.SOURCE,(HERE/"bridge_provider.pseudo").read_text())
 m.TEXT.update(policy_host='{"host":',policy_params=',"params":')
 sources["provider"]=m.source()
 m=modules["registry"]
 m.SOURCE=fn(m.SOURCE,"lease_adoption",lambda s:one(one(s,
  "put(w, 1200, get(w, 240))",
  "put(w, 1200, choose(get(w, 280) == 1, get(w, 1040), get(w, 240)))"),
  "        return call(o, w, 102, 3, get(w, 1040), 0, 0, 0, 0, 0, 0)",
  "        if get(w, 280) == 1:\n            return enter(w, 2, 103)\n        return call(o, w, 102, 3, get(w, 1040), 0, 0, 0, 0, 0, 0)"))
 m.SOURCE=fn(m.SOURCE,"fresh",lambda s:one(one(s,"at = qslot(w, at, S_CWD)","at = cp(w, S_P_CWD_JSON, at)"),"at = text_env_keys(w, at)","at = text_env_keys(w, at)\n    at = cp(w, S_P_ENV_KEYS, at)\n    at = text_created(w, at)"))
 m.TEXT["env_keys"]=',"env_keys":';m.TEXT["created"]=',"created_unix_ms":'
 m.SOURCE=fn(m.SOURCE,"immutable_record",lambda s:one(s,"string_eq(w, field(w, F_CWD), S_CWD) == False","process_cwd_matches(w, field(w, F_CWD)) == False"))
 oldenv="""    env = field(w, F_ENV_KEYS)
    if get(w, env + 32) != 2:
        return 0
    first = ARENA + 64 + get(w, env + 24) * 72
    second = ARENA + 64 + get(w, first + 16) * 72
    if str_is(w, first, 2) == False or str_is(w, second, 3) == False:
        return 0"""
 newenv="""    end = typed_value(w, field(w, F_ENV_KEYS), CHILD_IN)
    if end - CHILD_IN != get(w, S_P_ENV_KEYS + 8) or equal(w, CHILD_IN, get(w, S_P_ENV_KEYS), end - CHILD_IN) == False:
        return 0"""
 m.SOURCE=one(m.SOURCE,oldenv,newenv)
 m.SOURCE+="\ndef process_cwd_matches(w:mutbuf,row:u64) -> bool:\n    if get(w, PROCESS_STATE + 120) == 0:\n        return row == NONE or is_null(w, row)\n    return string_eq(w, row, S_CWD)\n"
 m.SOURCE=one(m.SOURCE,"        if fresh(w) == 0:","        if get(w, PROCESS_STATE + 32) != 0:\n            return resource_error(o, w)\n        if fresh(w) == 0:")
 m.TEXT["resource_error"]="macOS detached job backend cannot enforce requested CPU/memory limits;              no new job identity allocated or remote launch submitted"
 m.SOURCE+="\ndef resource_error(o:mutbuf,w:mutbuf) -> u32:\n    at = text_resource_error(w, INITIAL + 32)\n    put(w, INITIAL, BUSINESS_RESULT)\n    put(w, INITIAL + 8, 1)\n    put(w, INITIAL + 16, at - INITIAL - 32)\n    put(w, INITIAL + 24, 0)\n    return finish(o, w, INITIAL, at - INITIAL)\n"
 sources["registry"]=m.source()
 m=modules["process"]
 begin=m.SOURCE.index("        put(w, CHILD_IN, OPERATION_MAGIC)");end=m.SOURCE.index("    if phase >= 100",begin)
 m.SOURCE=m.SOURCE[:begin]+"""        put(w, 1912, 0)
        if get(w, 1504) != 0:
            return submit(o, w)
        put(w, 1904, 0)
        return enter(w, 3, 200)
"""+m.SOURCE[end:]
 m.SOURCE=one(m.SOURCE,"        return launch_ack(o, w)","        copy_state(w, CHILD_OUT, PROCESS_RAW_LAUNCH, get(w, 624))\n        bind(w, S_LAUNCH_RESULT, PROCESS_RAW_LAUNCH, get(w, 624))\n        return launch_ack(o, w)")
 m.SOURCE=one(m.SOURCE,"    if phase == 16:\n        put(w, 1904, 1)\n        return enter(w, 3, 200)","    if phase == 16:\n        return enter(w, 5, 900)")
 m.SOURCE=fn(m.SOURCE,"metadata",lambda s:one(s,"at = qslot(w, at, S_CWD)","at = cp(w, S_P_CWD_JSON, at)"))
 m.SOURCE=fn(m.SOURCE,"metadata",lambda s:one(s,"    at = text_execution(w, at)","    at = text_platform(w, at)\n    at = cp(w, S_P_PLATFORM, at)\n    at = text_mode(w, at)\n    at = cp(w, S_EXECUTION_MODE, at)\n    at = text_execution(w, at)"))
 m.SOURCE=fn(m.SOURCE,"metadata",lambda s:one(s,"    at = text_memory(w, at)","    at = text_nice(w, at)\n    at = cp(w, S_P_NICE, at)\n    at = text_cpu(w, at)\n    at = cp(w, S_P_CPU, at)\n    at = text_memory(w, at)"))
 m.TEXT.update(platform=',"platform":',mode=',"execution_mode":',execution=',"executable":',nice=',"nice":',cpu=',"cpu_quota_percent":',memory=',"memory_max_bytes":')
 m.SOURCE=fn(m.SOURCE,"advance",lambda text:text[:text.index("    if phase == 203:")]+"""    if phase == 203:
        if child_ok(w) == False:
            return enter(w,9,99)
        return enter(w,9,0)
    return 0""")
 sources["process"]=m.source()
 m=modules["status"]
 m.SOURCE=append_functions(m.SOURCE,(HERE/"bridge_status.pseudo").read_text())
 sources["status"]=m.source()
 m=modules["result"]
 m.SOURCE=ast.unparse(ast.parse((HERE/"bridge_result.pseudo").read_text()))+"\n"
 m.TEXT.update(result_open='{"audit_recorded":',audit_warning=',"audit_warning":"Operation result retained; completion audit unavailable. Reconcile using the existing job_id."',
  result_job=',"job":',result_launch=',"launch":',unknown_open='{"automatic_retry":false,"job_id":',
  unknown_close=',"outcome":"unknown","reconcile_via":"process_status","state":"launch_unknown","status_authoritative":false}',
  local_pending=',"local_record_pending":',reconcile_warning=',"reconcile_warning":"Remote launch outcome retained; local launch record update is pending. Use process_status with the existing job_id; do not create a new key."',
  not_reused=',"reused":false}',reuse_status=',"launch":null,"retried_launch":false,"reused":true,"status":')
 sources["result"]=m.source()
 for role in bridge.COMPONENTS:
  if role not in sources:sources[role]=modules[role].source()
 sources["json"]=old_json
 roles=(*bridge.ROLES,"projection")
 prefix,holes=template(out/"process_bridge_syscalls.S",roles)
 bridge.ROLES=roles;bridge.PACKER_MAGIC=b"HPRJBP01";bridge.template=lambda:(prefix,holes)
 sources["packer"]=bridge.packer_source()
 proof={"schema":"hepta.runtime.process-durable-controller.author.v1","source_commit":F3_COMMIT,"source_tree":F3_TREE,"roles":list(roles),"layout":constants,"components":{},
 "mechanical":{"prior":PIN(original_asm.encode()),"source":PIN(asm.encode()),"changes":asm_changes,"appended":asm_append,"whole_prior_inverse_exact":True,"zero_relocations":True},
 "business_scope":"ordinary process_start construction; physical and complete public domains require separate qualification",
 "current_limits":{"public_params_bytes":8388608,"host_projection_bytes":134217728,"state_bytes":1073741824,"pure_workspace":"exact HIA-reported mmap growth"},
 "borrowed_initialization":{"magic":"HIAOWN03","bytes":32,"outer_flags":14,"fields":["owner_lock_fd","legacy_lock_fd","replay_cache_fd"],"directory_authority":"original HIA noncreating path walk followed by exact inherited pair inode binding","original_HIAOWN01_HIAOWN02_complete_branches_retained":True},
 "unclosed_domains":["public owned-future route","None native target installation","MacOS detached target","other Process and Shell methods"]}
 for role,text in sources.items():
  old_text,old_raw=originals[role]
  old_doc=bridge.document(old_text,"mcp_job_bridge_"+role)
  print("AUTHOR_ROLE",role,flush=True)
  new_doc=bridge.document(text,"runtime_process_bridge_"+role)
  raw=render_assembly(new_doc).encode()
  old_aliases={n.name:"f"+str(i) for i,n in enumerate(ast.parse(old_text).body)}
  aliases={n.name:"f"+str(i) for i,n in enumerate(ast.parse(text).body)}
  rel=inverse(old_doc,new_doc,old_aliases,aliases,render_assembly);rel.update(prior_source=PIN(old_raw),source=PIN(raw),aliases=aliases)
  assert rel["whole_prior_inverse_bytes"]==PIN(old_raw)
  if new_doc["functions"]==old_doc["functions"]:
   proof["components"][role]={"external":"examples/hia_bootstrap/mcp_job_bridge_"+role+".hepta","source":PIN(old_raw),"unchanged":True}
  else:
   name="process_bridge_"+role+".hepta";(out/name).write_bytes(raw)
   (out/("process_bridge_"+role+"_composition.json")).write_bytes(JSON(rel))
   proof["components"][role]={"derived":name,"source":PIN(raw),"composition":PIN(JSON(rel)),"functions":len(new_doc["functions"]),
   "blocks":sum(len(f["blocks"]) for f in new_doc["functions"]),"operations":sum(len(b["ops"]) for f in new_doc["functions"] for b in f["blocks"])}
 for role,path in bridge.COMPANIONS.items():proof["components"][role]={"external":path,"source":PIN((h/path).read_bytes()),"unchanged":True}
 projection=(r/"native/process_launch_projection.hepta").read_bytes();assert PIN(projection)=={"bytes":369216,"sha256":"f93874853577adaf437a9b084edb67c91c37d9bd244d0f840df05147a21bc900"}
 proof["components"]["projection"]={"runtime":"native/process_launch_projection.hepta","source":PIN(projection)}
 frozen={}
 for name,m in sorted(sys.modules.items()):
  path=getattr(m,"__file__",None)
  if path and Path(path).resolve().is_relative_to(h):
   q=Path(path).resolve()
   if q.suffix==".py":frozen[q.relative_to(h).as_posix()]=PIN(q.read_bytes())
 frozen["tools/hia_mcp_job_bridge_syscalls.S"]=PIN(original_asm.encode())
 proof["author_inputs"]=frozen
 (out/"process_bridge_composition.json").write_bytes(JSON(proof))
 print(json.dumps({"status":"AUTHORED","changed":[k for k,v in proof["components"].items() if "derived" in v],"components":{k:{x:v[x] for x in ["functions","blocks","operations"] if x in v} for k,v in proof["components"].items()}},sort_keys=True),flush=True)
if __name__=="__main__":main()
