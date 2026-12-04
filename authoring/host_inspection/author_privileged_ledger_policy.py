#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author original privileged admission decisions, digest inputs and record bytes."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
FIELDS=['','host','action','key','payload','record','digest','result','version','idempotency_key','request_digest','state','observed','entered']
TEXT={
1:'privileged_action requires a stable nonblank 1..256-byte idempotency_key',
2:'privileged action payload must be a typed object',
3:'privileged_action idempotency conflict or unrecognized ledger version',
4:'privileged_action outcome indeterminate: remote effect may have occurred; reconcile without replay',
5:'privileged_action ledger has an invalid or incomplete terminal state',
6:'privileged ledger record exceeds maximum size',
11:'[',12:',',13:']',14:'{"action":',15:',"domain":"hepta.runtime.privileged-operation.v2","host":',16:',"payload":',17:'}',
18:'{"version":2,"host":',19:',"action":',20:',"idempotency_key":',21:',"request_digest":',
22:',"state":"entered","result":',23:',"state":"observed","result":',24:'null'}
def module(p,n):
 s=importlib.util.spec_from_file_location(n,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def writes(raw,offset,indent):
 lines=[]
 for i in range(0,len(raw),8):
  part=raw[i:i+8]
  if len(part)==8:lines.append(indent+'put(w,'+offset+'+'+str(i)+','+str(int.from_bytes(part,'little'))+')')
  else:
   for j,c in enumerate(part):lines.append(indent+'store(w,'+offset+'+'+str(i+j)+','+str(c)+')')
 return '\n'.join(lines)+'\n'
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 s=module(r/'authoring/public_publication_v1/source_support.py','host_privileged_ledger_support')
 original=(r/'src/mcp/runtime/privileged_ledger.rs').read_bytes();assert s.SHA(original)=='fe532a329ac12c12fcebcf89326dd24cc6a1e1fe168e397b1f955d76d4132300'
 for key in range(1,7):assert TEXT[key]in original.decode()
 assert '"version: u8"'not in original.decode()
 old=(r/'tests/hia_native/bellman_params_ci/source/native/bellman_params.hepta').read_bytes();assert s.SHA(old)=='e4f02f4bba338b1a77bb60319f39576471138bc5596280856c374fc3921d712e'
 names=json.loads((r/'tests/hia_native/bellman_params_ci/source/native/bellman_params.names.json').read_bytes())
 fields='def init_fields(w:mutbuf) -> u64:\n';at=33792
 for i,value in enumerate(FIELDS):
  if not i:continue
  raw=value.encode();fields+='    put(w,'+str(32768+i*16)+','+str(at)+')\n    put(w,'+str(32768+i*16+8)+','+str(len(raw))+')\n'+writes(raw,str(at),'    ');at=(at+len(raw)+7)//8*8
 fields+='    return 0\n';literals='def literal(w:mutbuf,kind:u64) -> u64:\n    at=get(w,18024)\n'
 for i,value in TEXT.items():
  raw=value.encode();literals+='    if kind=='+str(i)+':\n'+writes(raw,'at','        ')+'        put(w,18024,at+'+str(len(raw))+')\n        return 0\n'
 literals+='    return 0\n'
 pseudo=(r/'authoring/host_inspection/privileged_ledger_policy.pseudo').read_text()+'\n'+fields+'\n'+literals
 roots={n:names[n]for n in ['scan','node','find_field','children','text_is','decoded','read64','get','put','parse','classify']}
 constants=dict(P=16384,META=8192,FIELDS=32768,REQUEST=s.WORD('HPDLQ001'),RESPONSE=s.WORD('HPDLR001'),INVALID=0xffffffff,CAPACITY=0xfffffffe,MALFORMED=0xfffffffd)
 raw,aliases,proof=s.compile_new(s.tools(a.hepta),old,roots,pseudo,constants,'runtime_host_privileged_ledger_policy_v1')
 proof.update(schema='hepta.runtime.host-privileged-ledger-policy.author.v1',aliases=aliases,constants=constants,original_source=s.identity(original),canonical_Value_input_required=True,existing_record_already_original_typed_Record_required=True,digest_from_actual_sha256_required=True,filesystem_and_shard_lifetime_qualified=False,public_handler_qualified=False,runtime_python_required=False,runtime_rust_required=False,author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo.encode()))
 (out/'host_privileged_ledger_policy.hepta').write_bytes(raw);(out/'host_privileged_ledger_policy_composition.json').write_bytes(s.ENCODE(proof));(out/'complete.pseudo').write_text(pseudo);(out/'complete-original-privileged-ledger.rs').write_bytes(original)
 print(json.dumps({k:proof[k]for k in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
