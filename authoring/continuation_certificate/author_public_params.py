#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author certificate's exact Value typed layer before worker admission."""
import argparse,ast,importlib.util,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PRIOR="tests/hia_native/bellman_params_ci/source/native"
def initialize(name,base,table,texts):
 source="def "+name+"(w:mutbuf) -> u64:\n";at=base
 for index,text in sorted(texts.items()):
  raw=text.encode();source+="    put(w,"+str(table+index*16)+","+str(at)+")\n    put(w,"+str(table+index*16+8)+","+str(len(raw))+")\n"
  for k in range(0,len(raw),8):source+="    put(w,"+str(at+k)+","+str(int.from_bytes(raw[k:k+8].ljust(8,bytes(1)),"little"))+")\n"
  at+=(len(raw)+7)//8*8
 assert at<65536
 return source+"    return 0\n"
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=True)
 spec=importlib.util.spec_from_file_location("certificate_public_support",r/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);api=support.tools(a.hepta)
 original=(r/PRIOR/"bellman_params.hepta").read_bytes();assert support.SHA(original)=="e4f02f4bba338b1a77bb60319f39576471138bc5596280856c374fc3921d712e"
 names=json.loads((r/PRIOR/"bellman_params.names.json").read_bytes())
 fields=json.loads((HERE/"fields.json").read_text())
 constants=dict(P=16384,META=8192,FIELDS=32768,REQUEST=support.WORD("HCTPRQ01"),RESULT=support.WORD("HCTPRS01"),INVALID=0xffffffff,CAPACITY=0xfffffffe,MALFORMED=0xfffffffd)
 pseudo=(HERE/"public_params.pseudo").read_text()+"\n"+initialize("init_fields",33792,32768,{i:v for i,v in enumerate(fields) if i})
 roots={n:names[n] for n in ("scan","node","key_is","children","read64","get","put","parse","classify","type_error","length_error","missing","unknown")}
 raw,aliases,proof=support.compile_new(api,original,roots,pseudo,constants,"runtime_continuation_certificate_public_params")
 proof.update(schema="hepta.runtime.continuation-certificate-public-params.author.v1",aliases=aliases,constants=constants,original_typed_parser=support.identity(original),full_value_input_required=True,business_checks=False,permit_admission=False)
 (out/"continuation_certificate_public_params.hepta").write_bytes(raw);(out/"continuation_certificate_public_params_composition.json").write_bytes(support.ENCODE(proof))
 prior=(r/PRIOR/"bellman_params_diagnostic.hepta").read_bytes();assert support.SHA(prior)=="25e3a3fd54dbf13bd03a35f3daa589e255b951c4266442bf6bba932e7171f376"
 diag_names=json.loads((r/PRIOR/"bellman_params_diagnostic.names.json").read_bytes())
 old_author=(r/PRIOR/"bellman_params_diagnostic.author.txt").read_text()
 node=next(n for n in ast.parse(old_author).body if isinstance(n,ast.FunctionDef) and n.name=="compile")
 text={1:"invalid type: ",2:"invalid value: ",3:"invalid length ",4:"missing field `",5:"unknown field `",6:"unknown variant `",7:", expected ",9:"integer `",10:"floating point `",11:"null",12:"boolean `false`",13:"boolean `true`",14:"string ",15:"sequence",16:"map"}
 expected={1:"struct CertificateParams",2:"struct CertificateSource",3:"struct CertificateRow",4:"a string",5:"a sequence",6:"an array of length 6",7:"a boolean",8:"u32",9:"u8",10:"struct CertificateParams with 6 elements",11:"struct CertificateSource with 5 elements",12:"struct CertificateRow with 10 elements",13:"fewer elements in array"}
 text.update({100+k:v for k,v in expected.items()});text.update({200+i:fields[i] for i in range(1,22)})
 for index,(first,count) in enumerate(((1,6),(7,5),(12,10)),1):text[300+index]="one of "+", ".join("`"+x+"`" for x in fields[first:first+count])
 reply=next(n for n in ast.parse(old_author).body if isinstance(n,ast.FunctionDef) and n.name=="reply")
 delta=ast.unparse(node).replace("copy_workspace(","copy_range(")+"\n"+ast.unparse(reply)+"\n"+(HERE/"public_diagnostic.pseudo").read_text()+"\n"+initialize("init_literals",40960,32768,text)
 new,nmap,rel=support.compile_delta(api,prior,diag_names,delta,dict(P=16384,PARAMS_MAGIC=support.WORD("HCTPRS01"),INPUT_MAGIC=support.WORD("HCTPRQ01"),OUTPUT_MAGIC=support.WORD("HCTPDR01")),"runtime_continuation_certificate_public_diagnostic")
 rel.update(schema="hepta.runtime.continuation-certificate-public-diagnostic.author.v1",aliases=nmap,original=support.identity(prior),literal_text=text,retained_finite_f64_and_unicode_debug=True)
 (out/"continuation_certificate_public_diagnostic.hepta").write_bytes(new);(out/"continuation_certificate_public_diagnostic_composition.json").write_bytes(support.ENCODE(rel))
 print(json.dumps({"params":{k:proof[k] for k in ("source","functions","blocks","operations")},"diagnostic":{k:rel[k] for k in ("source","functions","blocks","operations")}}),flush=True)
if __name__=="__main__":main()
