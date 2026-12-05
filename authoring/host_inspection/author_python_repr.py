#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose complete Python string repr with a frozen whole-Unicode printable table."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location("host_python_repr_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
 source=(r/"native/host_python_json.hepta").read_bytes();assert s.SHA(source)=="bb8c84ec9c4f97e10402b37a609a5ffbfbf069260995442008328bf04befb2dc"
 meta=json.loads((r/"native/host_python_json_composition.json").read_bytes())
 data=(HERE/"python_repr_unicode.json").read_bytes();assert s.SHA(data)=="35b2de085d8c653e2662146b46a583fae2fdf5fe768cf0b9cf17f531bf881f3d"
 decoded=json.loads(data);ranges=decoded["nonprintable_ranges"]
 assert decoded["unicode_version"]=="16.0.0"and decoded["domain_codepoints"]==0x110000 and len(ranges)==737
 previous=-1;table="";chunks=[]
 for offset in range(0,len(ranges),48):
  name="table_part_"+str(offset//48);chunks.append(name);table+="\ndef "+name+"(w:mutbuf) -> u64:\n"
  for i in range(offset,min(offset+48,len(ranges))):
   start,end=ranges[i];assert previous<start<=end<=0x10ffff;previous=end
   table+="    put(w,"+str(1024+i*8)+","+str((start<<21)|end)+")\n"
  table+="    return 0\n"
 table+="\ndef table(w:mutbuf) -> u64:\n"
 for name in chunks:table+="    "+name+"(w)\n"
 table+="    return 0\n"
 own=(HERE/"python_repr.pseudo").read_text();pseudo=own+table
 constants={k:s.WORD(v)for k,v in dict(REQUEST="HPRPRQ01",RESPONSE="HPRPRS01",GROW_MAGIC="HGRWS002").items()}
 constants.update(INVALID=0xffffffff,SHORT=0xfffffffe,RESOURCE=0xfffffffc,GROW=0xffffffd0,RANGES=len(ranges))
 roots={name:meta["aliases"][old]for name,old in dict(read64="read64",get="get",put="put",decode="text_codepoint").items()}
 raw,names,proof=s.compile_new(s.tools(hepta),source,roots,pseudo,constants,"runtime_host_python_repr_v1")
 proof.update(schema="hepta.runtime.host-python-repr.author.v1",aliases=names,constants=constants,retained_native_decoder=s.identity(source),complete_original_Unicode_printable_data=s.identity(data),original_codepoints=0x110000,all_original_codepoints_observed=True,unicode_version="16.0.0",constant_table_chunks=len(chunks),maximum_ranges_per_chunk=48,request="HPRPRQ01/32: version,length,zero + complete UTF8 surrogatepass Python string",response="HPRPRS01/32: version,length,zero + complete Python repr string in UTF8",author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(own.encode()),actual_original_repr_qualified=False,whole_command_exception_and_public_Host_qualified=False)
 return {"host_python_repr.hepta":raw,"host_python_repr_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ("runtime","hepta","output"):p.add_argument("--"+key,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in ("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
