#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the original Linux PIDFD signal state machine entirely in HIA."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
TEXT={
1:'{"atomic_identity":true,"effective_uid":',
2:',"identity":',3:',"pid":',4:',"result":"',5:'probe_succeeded',6:'signal_sent',
7:'","signal":',8:',"termination_confirmed":false}\n',
9:'{"pid":',10:',"result":"signal_refused","signal":',
11:',"signal_syscall_attempted":false,"termination_confirmed":false}\n',
12:'{"identity":',13:',"refusal_reason":"kernel_permission_denied","result":"signal_refused","signal":',
14:',"signal_delivery_confirmed":false,"signal_syscall_attempted":true,"termination_confirmed":false}\n',
15:'/proc/',16:'/stat\0',17:'/proc/sys/kernel/random/boot_id\0',18:'linux:',
}
def literals():
 s='def literal(w:mutbuf,at:u64,kind:u64) -> u64:\n'
 for kind,value in TEXT.items():
  raw=value.encode();s+='    if kind=='+str(kind)+':\n'
  for at in range(0,len(raw),8):
   part=raw[at:at+8]
   if len(part)==8:s+='        put(w,at+'+str(at)+','+str(int.from_bytes(part,'little'))+')\n'
   else:
    for i,c in enumerate(part):s+='        store(w,at+'+str(at+i)+','+str(c)+')\n'
  s+='        return at+'+str(len(raw))+'\n'
 return s+'    return at\n'
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['runtime','hepta','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('host_signal_source_support',r/'authoring/public_publication_v1/source_support.py')
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 original=(r/'src/mcp/runtime/process_ops.py').read_bytes()
 assert support.SHA(original)=='5a8c03b281221eda9d95eba4ee8f811d304cad4b9d198995082bc91743d2fec1'
 prior=(r/'native/host_service_status_result.hepta').read_bytes()
 assert support.SHA(prior)=='6c5acd42534d539b61e57153113d03f829b21f81cc928dadb549524404a19b17'
 comp=json.loads((r/'native/host_service_status_result_composition.json').read_bytes())
 roots={n:comp['aliases'][n] for n in ['get','put','utf8','point','width','whitespace']}
 pseudo=(HERE/'signal_worker.pseudo').read_text()+'\n'+literals()
 constants={'STATE_BYTES':2097152,'INVALID':0xffffffff,'REQUEST_MAGIC':support.WORD('HSIGQ001'),'REQUEST':32768,'STAT':65536,'NONE':(1<<64)-1,'NEG1':(1<<64)-1,'NEG4':(1<<64)-4,'NEG13':(1<<64)-13,'NEG100':(1<<64)-100}
 raw,names,proof=support.compile_new(support.tools(a.hepta),prior,roots,pseudo,constants,'runtime_host_linux_signal_owner')
 proof.update(schema='hepta.runtime.host-linux-signal-owner.author.v1',aliases=names,original_source=support.identity(original),constants=constants,pseudo=support.identity(pseudo.encode()),original_kernel_profile='Linux pidfd_open plus pidfd_send_signal',proc_read_limit=None,workspace_growth='HIA requested whole-state relocation with guard',public_handler_qualified=False,actual_kernel_qualified=False)
 (out/'host_linux_signal_owner.hepta').write_bytes(raw);(out/'host_linux_signal_owner_composition.json').write_bytes(support.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations']}))
if __name__=='__main__':main()
