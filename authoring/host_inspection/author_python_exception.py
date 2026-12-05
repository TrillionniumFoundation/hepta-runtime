#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose exact original Python OS, timeout and Unicode exception strings."""
from pathlib import Path
import argparse,copy,importlib.util,json,struct,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
TEXT={1:"[Errno ",2:"] ",3:": ",4:" -> ",5:"Command '",6:", ",7:"' timed out after ",8:" seconds",9:"' codec can't decode byte 0x",10:" in position ",11:"' codec can't decode bytes in position ",12:"' codec can't encode character '",13:"' in position ",14:"' codec can't encode characters in position ",15:"Unknown error "}
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location("host_python_exception_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(hepta);assemble,render=api[3:]
 reprraw=(r/"native/host_python_repr.hepta").read_bytes();assert s.SHA(reprraw)=="5d1af2783fd8141bd0eb694ace9ff857f68a17efbe482105291378cb71eb5b50"
 jsonraw=(r/"native/host_python_json.hepta").read_bytes();assert s.SHA(jsonraw)=="bb8c84ec9c4f97e10402b37a609a5ffbfbf069260995442008328bf04befb2dc"
 reprmeta=json.loads((r/"native/host_python_repr_composition.json").read_bytes());jsonmeta=json.loads((r/"native/host_python_json_composition.json").read_bytes())
 a=assemble(reprraw).as_dict();b=assemble(jsonraw).as_dict();combined=copy.deepcopy(a);combined["module"]="runtime_host_python_exception_complete_imports"
 mapping={f["name"]:"f"+str(len(a["functions"])+i)for i,f in enumerate(b["functions"])};inverse={v:k for k,v in mapping.items()};proofrows=[]
 for before in b["functions"]:
  f=copy.deepcopy(before);f["name"]=mapping[before["name"]]
  for block in f["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=mapping[op["attrs"]["function"]]
  restored=copy.deepcopy(f);restored["name"]=inverse[restored["name"]]
  for block in restored["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
  assert restored==before;proofrows.append({"original":before["name"],"destination":f["name"],"inverse_ast_sha256":s.SHA(s.CANON(restored))});combined["functions"].append(f)
 assert combined["functions"][:len(a["functions"])]==a["functions"];union,unionstats=s.checked_program(api,combined)
 roots={name:reprmeta["aliases"][name]for name in ("read64","get","put","decode","table","emitted","escaped","hexadecimal")};roots["python_float"]=mapping[jsonmeta["aliases"]["python_float"]]
 own=(HERE/"python_exception.pseudo").read_text();pseudo=own+"\ndef literal(o:mutbuf,w:mutbuf,kind:u64) -> u64:\n"
 for kind,text in TEXT.items():
  pseudo+="    if kind=="+str(kind)+":\n"
  for byte in text.encode():pseudo+="        emitted(o,w,"+str(byte)+")\n"
  pseudo+="        return 0\n"
 pseudo+="    return 0\n"
 errdata=(HERE/"python_exception_linux_errno.json").read_bytes();assert s.SHA(errdata)=="f9ca7c119ff599a6427f71980c33ed8aa92ffd64c0953b4d59cab5bbeb0de9c9"
 errdoc=json.loads(errdata);assert errdoc["libc"]=="glibc"and errdoc["libc_version"]=="2.43"and errdoc["locale"]=="C"and errdoc["complete_original_domain"]==[0,4095]
 messages=errdoc["known_messages"];assert len(messages)==132 and max(map(int,messages))==133
 blob=bytearray();writes=[]
 for number in range(134):
  if str(number)not in messages:continue
  data=messages[str(number)].encode("ascii");assert data
  writes.extend([(20000+number*16,22528+len(blob)),(20008+number*16,len(data))]);blob.extend(data)
 assert len(blob)<=32768-22528
 for at in range(0,len(blob),8):writes.append((22528+at,int.from_bytes(blob[at:at+8].ljust(8,b"\0"),"little")))
 chunks=[]
 for offset in range(0,len(writes),48):
  name="error_table_part_"+str(offset//48);chunks.append(name);pseudo+="\ndef "+name+"(w:mutbuf) -> u64:\n"
  for at,value in writes[offset:offset+48]:pseudo+="    put(w,"+str(at)+","+str(value)+")\n"
  pseudo+="    return 0\n"
 pseudo+="\ndef error_table(w:mutbuf) -> u64:\n    fill_range(w,20000,2144,0)\n"
 for name in chunks:pseudo+="    "+name+"(w)\n"
 pseudo+="    return 0\n"
 constants={k:s.WORD(v)for k,v in dict(REQUEST="HPYERQ01",RESPONSE="HPYERS01",GROW_MAGIC="HGRWS002").items()}
 constants.update(INVALID=0xffffffff,SHORT=0xfffffffe,RESOURCE=0xfffffffc,GROW=0xffffffd0,THREE_HUNDRED=struct.unpack("<Q",struct.pack("<d",300.0))[0])
 raw,names,proof=s.compile_new(api,union,roots,pseudo,constants,"runtime_host_python_exception_v1")
 proof.update(schema="hepta.runtime.host-python-exception.author.v1",aliases=names,constants=constants,complete_Linux_C_locale_strerror_data=s.identity(errdata),complete_original_errno_domain=[0,4095],complete_repr_source=s.identity(reprraw),complete_json_source=s.identity(jsonraw),whole_repr_union_prefix_exact=True,whole_json_union_inverse_ast_exact=proofrows,union_stats=unionstats,literals=TEXT,author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(own.encode()),request="HPYERQ01/128: version,kind,a,b,n1,n2,n3,start,end,six zero words + complete fields",response="HPYERS01/32: version,length,zero + complete original exception string in UTF8 surrogatepass",scope="Private original-derived OS, fixed-helper timeout, actual codec error attributes, and complete Linux glibc 2.43 C-locale errno lookup. Live command failure-origin and other OS libc profiles remain separate.",actual_original_exceptions_qualified=False,whole_command_failure_origin_and_public_Host_qualified=False)
 return {"host_python_exception.hepta":raw,"host_python_exception_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ("runtime","hepta","output"):p.add_argument("--"+key,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in ("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
