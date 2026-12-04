#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author complete original signal validation and acknowledgement retention in HIA."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
FIELDS=['','params','remote','host','pid','signal','expected_identity','result','signal_syscall_attempted','termination_confirmed','signal_delivery_confirmed','refusal_reason','identity','atomic_identity','effective_uid','signal_refused','kernel_permission_denied','probe_succeeded','signal_sent']
TEXT={
1:'{\n  "atomic_identity": ',2:',\n  "audit_recorded": ',
3:',\n  "audit_warning": "Signal helper outcome retained; completion audit unavailable. Do not resend the signal automatically."',
4:',\n  "automatic_retry": false',5:',\n  "effective_uid": ',6:',\n  "identity": ',7:',\n  "pid": ',8:',\n  "result": ',9:',\n  "signal": ',10:',\n  "termination_confirmed": false\n}',
11:'{\n  "audit_recorded": ',12:',\n  "expected_identity": ',13:',\n  "host": ',14:',\n  "outcome": "unknown"',
15:',\n  "reconcile_warning": "Signal delivery is not confirmed. Inspect the existing PID/start identity; do not resend automatically."',
16:',\n  "result": "signal_outcome_unknown"',17:'true',18:'false',19:'null',
20:'Operator signal helper refused before the signal syscall; no signal sent.',
21:'Operator signal permission denied by the kernel; no signal delivered.',
22:'"probe_succeeded"',23:'"signal_sent"',24:'pid must identify exactly one positive host process',
25:'signal must be in 0..64 and supported by the target OS',26:'expected_identity must contain 1..256 bytes',
}
def writes(raw,offset):
 result=''
 for i in range(0,len(raw),8):
  part=raw[i:i+8]
  if len(part)==8:result+='        put(w,'+offset+'+'+str(i)+','+str(int.from_bytes(part,'little'))+')\n'
  else:
   for j,c in enumerate(part):result+='        store(w,'+offset+'+'+str(i+j)+','+str(c)+')\n'
 return result
def literals():
 source='def literal(w:mutbuf,kind:u64) -> u64:\n    at=get(w,18024)\n'
 for kind,value in TEXT.items():
  raw=value.encode();source+='    if kind=='+str(kind)+':\n'+writes(raw,'at')+'        put(w,18024,at+'+str(len(raw))+')\n        return 0\n'
 return source+'    return 0\n'
def fields():
 source='def init_fields(w:mutbuf) -> u64:\n';at=33792
 for i,value in enumerate(FIELDS):
  if i==0:continue
  raw=value.encode();source+='    put(w,'+str(32768+i*16)+','+str(at)+')\n    put(w,'+str(32768+i*16+8)+','+str(len(raw))+')\n'
  source+=writes(raw,str(at)).replace('        ','    ');at=(at+len(raw)+7)//8*8
 return source+'    return 0\n'
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('signal_outcome_support',r/'authoring/public_publication_v1/source_support.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
 old=(r/'tests/hia_native/bellman_params_ci/source/native/bellman_params.hepta').read_bytes();assert s.SHA(old)=='e4f02f4bba338b1a77bb60319f39576471138bc5596280856c374fc3921d712e'
 names=json.loads((r/'tests/hia_native/bellman_params_ci/source/native/bellman_params.names.json').read_bytes())
 original=(r/'src/mcp/runtime/operator.rs').read_bytes();assert s.SHA(original)=='f9adf20f5cb6bdcfd15f993c1a548c5f35936fc060e0844a22742025b0afcaa3'
 pseudo=(HERE/'signal_outcome.pseudo').read_text()+'\n'+fields()+'\n'+literals()
 roots={n:names[n] for n in ['scan','node','find_field','children','text_is','decoded','read64','get','put','parse','classify']}
 constants=dict(P=16384,META=8192,FIELDS=32768,REQUEST=s.WORD('HSORQ001'),RESPONSE=s.WORD('HSORR001'),INVALID=0xffffffff,CAPACITY=0xfffffffe,MALFORMED=0xfffffffd)
 raw,aliases,proof=s.compile_new(s.tools(a.hepta),old,roots,pseudo,constants,'runtime_host_signal_outcome')
 proof.update(schema='hepta.runtime.host-signal-outcome.author.v1',aliases=aliases,original_source=s.identity(original),original_typed_json=s.identity(old),constants=constants,canonical_Value_input_required=True,original_functions=['validate_signal','unknown_signal','retain_signal_outcome','retain_signal_after_audit'],header_words=['HSORQ001','version1','canonical_object_bytes','transport_ok','exit_success','completion_audit_ok','operation0retain1validate','reserved0'],runtime_python_required=False,runtime_rust_required=False,actual_audit_dispatch_qualified=False,public_handler_qualified=False)
 (out/'host_signal_outcome.hepta').write_bytes(raw);(out/'host_signal_outcome_composition.json').write_bytes(s.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
