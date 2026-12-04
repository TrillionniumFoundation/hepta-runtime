#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive a complete original HIA controller-role capturer with private FD transfer."""
from pathlib import Path
import argparse,ast,copy,hashlib,importlib,inspect,json,struct,subprocess,sys,tempfile
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
F3_COMMIT="0a352be3d9c64eccb9ab7c27c99052bf7899556f"
F3_TREE="19ee4a9f7e9766a0c6c44bf3350a14a4abdd40c3"
ROLES=("bootstrap","files","controller_json","sha","bridge")
PIN=lambda raw:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
JSON=lambda value:(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def one(text,before,after):
 assert text.count(before)==1,(before[:100],text.count(before))
 return text.replace(before,after,1)
def function(text,name):
 nodes=[n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef)and n.name==name];assert len(nodes)==1,name
 return ast.get_source_segment(text,nodes[0])
def inverse(before,after,old_source,new_source,render):
 old_alias={n.name:"f"+str(i)for i,n in enumerate(ast.parse(old_source).body)}
 new_alias={n.name:"f"+str(i)for i,n in enumerate(ast.parse(new_source).body)}
 backward={v:k for k,v in new_alias.items()};new={f["name"]:f for f in after["functions"]};saved={};kept={};restored=[]
 for f in before["functions"]:
  alias=next(k for k,v in old_alias.items()if v==f["name"]);destination=new_alias.get(alias);candidate=copy.deepcopy(new.get(destination))
  if candidate:
   candidate["name"]=f["name"]
   for block in candidate["blocks"]:
    for op in block["ops"]:
     if op["op"]=="call":op["attrs"]["function"]=old_alias.get(backward.get(op["attrs"]["function"]),"not-in-predecessor")
  if candidate==f:kept[f["name"]]=destination;restored.append(candidate)
  else:saved[f["name"]]=f;restored.append(copy.deepcopy(f))
 doc=dict(schema=before["schema"],module=before["module"],functions=restored);assert doc==before
 return dict(retained_function_mapping=kept,changed_or_unreachable_predecessor_functions=saved,whole_prior_inverse_ast_exact=True,whole_prior_inverse_bytes=PIN(render(doc).encode()))
def mechanics(original):
 text=original;changes=[]
 def change(before,after):
  nonlocal text
  position=text.index(before);text=one(text,before,after);changes.append(dict(offset=position,before=before,after=after))
 change("    cmp QWORD PTR [rsp],5\n","    cmp QWORD PTR [rsp],3\n")
 change("    cmp r9,4\n","    cmp r9,2\n")
 change("    mov QWORD PTR [r15+112],4\n","    mov QWORD PTR [r15+112],2\n")
 change("    add rbx,56\n","    add rbx,40\n")
 start=text.index("    .byte 0xb9\n.global mcp_service_audit_size_hole")
 end=text.index("advance:\n",start);change(text[start:end],"")
 start=text.index("    cmp QWORD PTR [r15+16],0\n")
 end=text.index("module_bootstrap:\n",start)
 change(text[start:end],"    cmp QWORD PTR [r15+16],0\n    je module_bootstrap\n    cmp QWORD PTR [r15+16],7\n    je module_files\n    jmp invalid\n")
 start=text.index("module_bootstrap:\n");end=text.index("returned:\n",start)
 bootstrap=text[start:text.index("module_setup:\n",start)]
 files=text[text.index("module_files:\n",start):text.index("module_state:\n",start)]
 change(text[start:end],bootstrap+files)
 change("    cmp eax,4\n    je json_action\n","")
 start=text.index("json_action:\n");end=text.index("pure_action:\n",start);change(text[start:end],"")
 start=text.index("    cmp QWORD PTR [rsp+88],4\n");end=text.index("call_json:\n",start)
 change(text[start:end],"    cmp QWORD PTR [r14],7\n    je call_controller_json\n    jmp invalid\n")
 start=text.index("call_json:\n");end=text.index("buffer_return:\n",start)
 selected=text[text.index("call_controller_json:\n",start):text.index("call_output_schema:\n",start)]
 change(text[start:end],selected)
 change(".global mcp_service_audit_pin\n.Laudit_pin_data:\nmcp_service_audit_pin: .zero 32\n","")
 restored=text
 for item in reversed(changes):
  at=item["offset"];size=len(item["after"]);assert restored[at:at+size]==item["after"]
  restored=restored[:at]+item["before"]+restored[at+size:]
 assert restored==original
 return text,changes
def template(path):
 with tempfile.TemporaryDirectory(prefix="process-role-bank-author-")as temp:
  obj=Path(temp)/"code.o";raw=Path(temp)/"code.bin"
  subprocess.run(["as","--64",str(path),"-o",str(obj)],check=True,capture_output=True)
  assert "R_X86_64"not in subprocess.check_output(["objdump","-r",str(obj)],text=True)
  subprocess.run(["objcopy","-O","binary","-j",".text",str(obj),str(raw)],check=True,capture_output=True)
  symbols={name:int(at,16)for at,_,name in(line.split()for line in subprocess.check_output(["nm","-n",str(obj)],text=True).splitlines())};assert symbols["_start"]==0;code=raw.read_bytes()
 header=(b"\x7fELF\x02\x01\x01"+bytes(9)+struct.pack("<HHIQQQIHHHHHH",2,62,1,0x4000b0,64,0,0,64,56,2,0,0,0)+struct.pack("<IIQQQQQQ",1,5,0,0x400000,0x400000,0,0,4096)+struct.pack("<IIQQQQQQ",0x6474e551,6,0,0,0,0,0,16))
 holes={name:176+symbols["mcp_service_"+name+"_hole"]for name in ROLES}
 holes.update(bridge_size=176+symbols["mcp_service_bridge_size_hole"],bridge_pin=176+symbols["mcp_service_bridge_pin"])
 return header+code,holes
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 def git(*args):return subprocess.check_output(["git","--no-replace-objects","-C",str(h),*args]).decode().strip()
 assert git("rev-parse","HEAD")==F3_COMMIT and git("rev-parse","HEAD^{tree}")==F3_TREE
 sys.path.insert(0,str(h))
 from tools import generate_hia_mcp_service as service
 from tools import generate_hia_mcp_service_bootstrap as bootstrap
 from tools import generate_hia_mcp_service_transport as transport
 from tools import generate_hia_mcp_service_owner_common as common
 from hepta.hia_agent_assembly import render_assembly
 prior=bootstrap.source();before=service.document(prior,"mcp_service_bootstrap")
 prior_raw=(h/"examples/hia_bootstrap/mcp_service_bootstrap.hepta").read_bytes();assert render_assembly(before).encode()==prior_raw
 old_packer=service.packer_source();old_packer_doc=service.document(old_packer,"mcp_service_packer")
 old_packer_raw=(h/"examples/hia_bootstrap/mcp_service_packer.hepta").read_bytes();assert render_assembly(old_packer_doc).encode()==old_packer_raw
 original_asm=(h/"tools/hia_mcp_service_syscalls.S").read_text();assembly,mechanical_changes=mechanics(original_asm)
 (out/"process_role_bank.S").write_text(assembly);prefix,holes=template(out/"process_role_bank.S")
 fragment=ast.unparse(ast.parse((HERE/"role_bank.pseudo").read_text()))+"\n"
 source=bootstrap.SOURCE
 source=one(source,"get(w, 112) != 4","get(w, 112) != 2")
 source=one(source," or get(w, 128) < 64 or get(w, 128) > AUDIT_CAP","")
 source=one(source,"if arguments(w) == False:","if bank_arguments(w) == False:")
 source=one(source,"return walk(w, 0, 10, get(w, S_CONFIG_DIR), get(w, S_CONFIG_DIR + 8), 0)","return walk(w, 0, 20, get(w, S_CONTROLLER_DIR), get(w, S_CONTROLLER_DIR + 8), 0)")
 old=function(source,"advance");new=one(old,"    if phase == 51:","    if phase >= 60 and phase <= 62:\n        return export_advance(o,w,phase,result)\n    if phase == 51:")
 begin=new.index("        if elf(w, AUDIT_IMAGE, get(w, 128), 0) == False:");end=new.index("    if phase >= 60",begin)
 new=new[:begin]+"        return export_roles(o,w)\n"+new[end:]
 source=one(source,old,new)
 source+="\n"+fragment+"\n"+function(transport.SOURCE,"bridge_role")+"\n"
 bootstrap.SOURCE=source
 common.C.update(BANK_DATA=100352,BANK_CONTROL=101248,BANK_IOV=101328,BANK_MESSAGE=101344,BANK_POINTERS=101408,BANK_MAGIC=int.from_bytes(b"HPRBANK1","little"))
 new_source=bootstrap.source();after=service.document(new_source,"runtime_process_role_bank_bootstrap");raw=render_assembly(after).encode()
 relation=inverse(before,after,prior,new_source,render_assembly);assert relation["whole_prior_inverse_bytes"]==PIN(prior_raw)
 (out/"process_role_bank_bootstrap.hepta").write_bytes(raw)
 (out/"process_role_bank_bootstrap_composition.json").write_bytes(JSON(dict(schema="hepta.runtime.process-role-bank-bootstrap.author.v1",source=PIN(raw),prior_source=PIN(prior_raw),**relation)))
 author=inspect.getsource(service.packer_source);changed=author;changes=[]
 for old,new in [
  ("head = 8 + count * 8 + 64","head = 8 + count * 8 + 32"),
  ("b'HIAMSP03'","b'HPRBPK01'"),
  ("index >= {count - 2}","index >= {count - 1}"),
  ("{8 + (count - 2) * 8}","{8 + (count - 1) * 8}")]:
  # The two audit lines are extracted by their exact line content below.
  if "audit_"in old:continue
  changed=one(changed,old,new);changes.append(dict(before=old,after=new))
 for marker in ['holes["audit_size"]','holes["audit_pin"]']:
  lines=[line for line in changed.splitlines(keepends=True)if marker in line];assert len(lines)==1
  changed=one(changed,lines[0],"");changes.append(dict(before=lines[0],after=""))
 environment=dict(service.__dict__,ROLES=ROLES,template=lambda:(prefix,holes));exec(changed,environment)
 packer_source=environment["packer_source"]();packer_doc=service.document(packer_source,"runtime_process_role_bank_packer");packer_raw=render_assembly(packer_doc).encode()
 relation_packer=inverse(old_packer_doc,packer_doc,old_packer,packer_source,render_assembly);assert relation_packer["whole_prior_inverse_bytes"]==PIN(old_packer_raw)
 (out/"process_role_bank_packer.hepta").write_bytes(packer_raw)
 (out/"process_role_bank_packer_composition.json").write_bytes(JSON(dict(schema="hepta.runtime.process-role-bank-packer.author.v1",source=PIN(packer_raw),prior_source=PIN(old_packer_raw),author_changes=changes,**relation_packer)))
 components={"bootstrap":dict(derived="process_role_bank_bootstrap.hepta",source=PIN(raw)),"files":dict(external="examples/hia_bootstrap/mcp_service_files.hepta"),"controller_json":dict(external=service.COMPANIONS["controller_json"]),"sha":dict(external=service.COMPANIONS["sha"])}
 for role,row in components.items():
  if "external"in row:row["source"]=PIN((h/row["external"]).read_bytes())
 proof=dict(schema="hepta.runtime.process-role-bank.author.v1",hepta_source_commit=F3_COMMIT,hepta_source_tree=F3_TREE,roles=list(ROLES),components=components,packer=PIN(packer_raw),mechanical=dict(prior=PIN(original_asm.encode()),source=PIN(assembly.encode()),changes=mechanical_changes,complete_prior_source_path="tools/hia_mcp_service_syscalls.S",whole_prior_inverse_exact=True,zero_relocations=True),template=dict(source=PIN(prefix),holes=holes),reply=dict(magic="HPRBANK1",bytes=896,version=1,roles=13,record_bytes=64,catalog_sha256_offset=32,record_fields=["ordinal","zero_fd_placeholder","image_bytes","sha256_32_bytes","reserved_zero"],rights="one SOL_SOCKET/SCM_RIGHTS message carrying13 descriptors in record order",endpoint="private AF_UNIX SOCK_SEQPACKET stdout",controller_ordinal=0),original_roles=list(bootstrap.ROLES),original_role_caps=list(bootstrap.CAPS),original_catalog_pin=hashlib.sha256((h/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes()).hexdigest(),runtime_python_required=False,runtime_rust_required=False,public_process_business=False,normal_compile_required=True)
 tree={}
 for record in subprocess.check_output(["git","--no-replace-objects","-C",str(h),"ls-tree","-rz","HEAD"]).split(b"\0"):
  if record:
   meta,path=record.split(b"\t",1);mode,kind,oid=meta.split();tree[path.decode()]=(mode,kind,oid.decode())
 paths={h/"tools/hia_mcp_service_syscalls.S",h/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",h/"examples/hia_bootstrap/mcp_service_bootstrap.hepta",h/"examples/hia_bootstrap/mcp_service_packer.hepta"}
 paths.update(h/row["external"]for row in components.values()if "external"in row)
 for module in tuple(sys.modules.values()):
  q=getattr(module,"__file__",None)
  if q and Path(q).resolve().is_relative_to(h):paths.add(Path(q).resolve())
 inputs={}
 for path in sorted(paths):
  relative=path.relative_to(h).as_posix();body=path.read_bytes();oid=hashlib.sha1(b"blob "+str(len(body)).encode()+b"\0"+body).hexdigest()
  assert relative in tree and tree[relative][1]==b"blob"and tree[relative][2]==oid,relative
  inputs[relative]=PIN(body)
 proof["whole_original_source_inputs"]=inputs
 (out/"process_role_bank_composition.json").write_bytes(JSON(proof))
 print(json.dumps(dict(status="AUTHORED",bootstrap=PIN(raw),bootstrap_functions=len(after["functions"]),bootstrap_blocks=sum(len(f["blocks"])for f in after["functions"]),packer=PIN(packer_raw),mechanical=PIN(assembly.encode()),components=components)),flush=True)
if __name__=="__main__":main()
