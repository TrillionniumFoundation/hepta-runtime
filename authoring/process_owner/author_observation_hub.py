#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally construct the explicit record-response hub; preserve the whole old owner."""
from pathlib import Path
import argparse,hashlib,json,sys
sys.dont_write_bytecode=True
SHA=lambda b:hashlib.sha256(b).hexdigest()
PRIOR_AUTHOR="003819cd7d495775936d9d5bd4370d3aaa60eeeaf9375c8faed5e2b1f6087e1a"
PRIOR_BOUNDARY="fc5a122a3b572039b1ef0a87af5b98b456e0357410b48925304b75ec34593e6d"
BEFORE='    cmp QWORD PTR [r15+8],1\n    ja .Lph_node_protocol\n    cmp QWORD PTR [r15+24],0\n'
AFTER='    cmp QWORD PTR [r15+8],1\n    jbe .Lph_node_record_kind_admitted\n    cmp QWORD PTR [r15+8],2\n    jne .Lph_node_protocol\n    cmp QWORD PTR [r13+PH_N_LENGTH],80\n    jb .Lph_node_protocol\n    mov rax,[r13+PH_N_INPUT]\n    test rax,rax\n    jz .Lph_node_protocol\n    mov rdx,0x3330305157525048 /* exact owned HPRWQ003 */\n    cmp [rax],rdx\n    jne .Lph_node_protocol\n.Lph_node_record_kind_admitted:\n    cmp QWORD PTR [r15+24],0\n'

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","executor-build","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True)
 path=r/"authoring/process_owner/author_public_hub.py";raw=path.read_bytes();assert SHA(raw)==PRIOR_AUTHOR
 old=(r/"asm/process_public_hub.S").read_bytes();assert SHA(old)==PRIOR_BOUNDARY
 assert old.count(BEFORE.encode())==1
 derived=old.replace(BEFORE.encode(),AFTER.encode());assert derived.replace(AFTER.encode(),BEFORE.encode())==old
 current=(r/"asm/process_observation_hub.S").read_bytes();assert current==derived
 before="asm/process_public_hub.S";after="asm/process_observation_hub.S"
 text=raw.decode();assert text.count(before)==2
 text=text.replace(before,after);assert text.replace(after,before).encode()==raw
 ns={"__name__":"complete_process_record_response_hub","__file__":str(path)}
 prior=sys.argv;sys.argv=[str(path),"--runtime",str(r),"--executor-build",str(a.executor_build),"--output",str(a.output)]
 try:exec(compile(text,str(path),"exec"),ns);ns["main"]()
 finally:sys.argv=prior
 receipt=a.output/"BUILD.json";meta=json.loads(receipt.read_bytes())
 meta["response_domain_successor"]=dict(author=dict(path="authoring/process_owner/author_observation_hub.py",bytes=Path(__file__).stat().st_size,sha256=SHA(Path(__file__).read_bytes())),predecessor=dict(path="asm/process_public_hub.S",bytes=len(old),sha256=SHA(old)),source=dict(path="asm/process_observation_hub.S",bytes=len(derived),sha256=SHA(derived)),whole_predecessor_inverse_exact=True,exact_before=BEFORE,exact_after=AFTER,rule="Original kind0/1 retained; kind2 admitted only for the exact owned Q003 request with extent>=80; all reset/reap/FD/quarantine rules unchanged")
 receipt.write_text(json.dumps(meta,sort_keys=True,indent=2)+"\n")
 print(json.dumps({"status":"EXPLICIT_RECORD_RESPONSE_HUB","source_sha256":SHA(derived),"build_receipt_sha256":SHA(receipt.read_bytes())}),flush=True)
if __name__=="__main__":main()
