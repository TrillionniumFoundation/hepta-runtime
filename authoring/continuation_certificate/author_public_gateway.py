#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose certificate's complete typed-before-admission public HIA handler."""
import argparse,importlib.util,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def literal(name,text):
 raw=text.encode();p="def "+name+"(w:mutbuf,at:u64) -> u64:\n"
 for i,v in enumerate(raw):p+="    store(w,at+"+str(i)+","+str(v)+")\n"
 return p+"    return "+str(len(raw))+"\n"
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=True)
 spec=importlib.util.spec_from_file_location("certificate_gateway_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta)
 old=(r/"native/extract_gateway.hepta").read_bytes();assert s.SHA(old)=="0ef9fb3fb78e03f695ddad302adff0cdcf24d2cef3c2ad3df3a5ae294265eb49"
 names=json.loads((r/"native/extract_gateway_composition.json").read_bytes())["aliases"]
 roots={n:names[n] for n in ("region","region_capacity","reserve","request_grow","pending_grow","admit_growth","delivery_again","load","get","put")}
 tool=b"weight_continuation_certificate"
 exact="def exact_name(s:readbuf,at:u64) -> bool:\n"
 for i,v in enumerate(tool):exact+="    if byte(s,at+"+str(i)+")!="+str(v)+":\n        return False\n"
 exact+="    return True\n"
 texts={"error_prefix":'{"code":-32602,"message":"failed to deserialize parameters: ',"error_suffix":'"}',"result_prefix":'{"content":[{"type":"text","text":"',"modern_result_prefix":'{"resultType":"complete","content":[{"type":"text","text":"',"success_suffix":'"}],"isError":false}',"business_suffix":'"}],"isError":true}'}
 pseudo=(HERE/"public_gateway.pseudo").read_text()+"\n"+exact
 for n,t in texts.items():pseudo+="\n"+literal(n,t)
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,CALL=0xfffffff0,DELIVERY=0xffffffcd,FIRST_ERROR=0xffff0000,MAXIMUM=2**64-1,NAME_BYTES=len(tool),
 REQUEST_MAGIC=s.WORD("HRLYRQ01"),RESULT_MAGIC=s.WORD("HRTCRS01"),STATE_MAGIC=s.WORD("HCCGST01"),ACTION_MAGIC=s.WORD("HCCGAC01"),
 TYPED_REQUEST=s.WORD("HCTPRQ01"),TYPED_RESULT=s.WORD("HCTPRS01"),DIAGNOSTIC_RESULT=s.WORD("HCTPDR01"),WORKER_REQUEST=s.WORD("HCCFRQ01"),WORKER_RESULT=s.WORD("HBLCLR01"))
 raw,aliases,proof=s.compile_new(api,old,roots,pseudo,constants,"runtime_continuation_certificate_public_gateway")
 proof.update(schema="hepta.runtime.continuation-certificate-public-gateway.author.v1",aliases=aliases,
 request=dict(magic="HRLYRQ01",header_bytes=48,version_offset=8,versions=[2,3],arguments_bytes_offset=16,capabilities_present_offset=24,capabilities_bytes_offset=32,tool_name_bytes_offset=40,payload_order=["canonical_arguments","client_capabilities","decoded_tool_name"],canonical_arguments_authority={"frontend":{"path":"native/public_inode_frontend.hepta","bytes":412902,"sha256":"cdf3f9c997c05222a3e3d49af4c8b04c4d8735eeed336c4782fb3c405eb645e7","prepare_arguments":"f11","after_value":"f4","prepare_binary_read":"f100","arguments_region":4,"capabilities_region":3,"absent_arguments":"{}"},"value":{"path":"native/serde_json_span.hepta","bytes":418147,"sha256":"eb7bf96e7944d8d69fa0ee441ecbf3fc2a79daaa233a3f9706f0fc324eb39f7d","profile":"history.v1","request_magic":"HJSMS002","response_magic":"HJSVR002"},"admission":{"path":"native/runtime_mcp_admission.hepta","after_capabilities":"f14","finish":"f3"}}),
 response=dict(magic="HRTCRS01",header_bytes=64,entry_return=64,payload_bytes_offset=40,complete_extent="64+payload_bytes",kind_offset=8,is_error_offset=16,constructor_policy_offset=24),
 action=dict(magic="HCCGAC01",offset=256,bytes=112,entry_return=0xfffffff0,targets={"0":104,"1":105,"2":101},pending_targets=[2]),
 original_source=s.identity(old),typed_before_worker_admission=True,runtime_python_required=False,runtime_rust_required=False,public_handler_qualified=False)
 (out/"continuation_certificate_public_gateway.hepta").write_bytes(raw);(out/"continuation_certificate_public_gateway_composition.json").write_bytes(s.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
