#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author service probes as a HIA coordinator of fixed native children."""
from pathlib import Path
from hashlib import sha256
import argparse,ast,importlib.util,json,sys
sys.dont_write_bytecode=True
TEXT={"1":"/run/user/","2":"XDG_RUNTIME_DIR=","3":"DBUS_SESSION_BUS_ADDRESS=","4":"unix:path=","5":"/bus","10":"systemctl","11":"--user","12":"show","13":"--no-pager","14":"--property=LoadState,ActiveState,SubState,UnitFileState,Result,MainPID,ExecMainStatus,Description,InvocationID","15":"--","16":"launchctl","17":"print","18":"system/","20":"{\"services\":["}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('host_service_collector_support',r/'authoring/public_publication_v1/source_support.py')
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 original=(r/'src/mcp/runtime/service_inspect.py').read_bytes();assert sha256(original).hexdigest()=='39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1'
 statements=ast.parse(original).body;values={}
 for node in statements:
  if isinstance(node,ast.Assign)and len(node.targets)==1 and isinstance(node.targets[0],ast.Name)and node.targets[0].id in['PROPERTIES','MAX_PROBE_SECONDS','TOTAL_SECONDS']:values[node.targets[0].id]=ast.literal_eval(node.value)
 assert TEXT['14']=='--property='+','.join(values['PROPERTIES'])and values['MAX_PROBE_SECONDS']==3 and values['TOTAL_SECONDS']==15
 pure={}
 for name,expected in[('host_service_status_result','6c5acd42534d539b61e57153113d03f829b21f81cc928dadb549524404a19b17'),('host_service_launchd_result','22004aadc18b09ec132aaca51a705f91e61c4e68c4cd02c146070743a787e6e0')]:
  raw=(r/'native'/(name+'.hepta')).read_bytes();assert sha256(raw).hexdigest()==expected;pure[name]=support.identity(raw)
 pseudo=(r/'authoring/host_inspection/service_collector.pseudo').read_text()
 pseudo+='\ndef literal(w:mutbuf,at:u64,kind:u64) -> u64:\n'
 for kind,value in TEXT.items():
  raw=value.encode();pseudo+='    if kind=='+kind+':\n'
  for at in range(0,len(raw),8):
   part=raw[at:at+8]
   if len(part)==8:pseudo+='        put(w,at+'+str(at)+','+str(int.from_bytes(part,'little'))+')\n'
   else:
    for j,c in enumerate(part):pseudo+='        store(w,at+'+str(at+j)+','+str(c)+')\n'
  pseudo+='        return at+'+str(len(raw))+'\n'
 pseudo+='    return at\n'
 constants={k:support.WORD(v)for k,v in{'REQUEST':'HSCORQ01','STATE':'HSCOWS01','RESPONSE':'HOBLRS01','ACTION':'HJAUA001','IO_REQUEST':'HOBIRQ01','IO_RESPONSE':'HOBIRS01','COMMAND_REQUEST':'HOBCRQ01','COMMAND_REPLY':'HOBCRP01','SERVICE_REQUEST':'HSVCQ001','SERVICE_REPLY':'HSVCR001','MAC_REQUEST':'HSVMQ001','MAC_REPLY':'HSVMR001','KEY_XDG_A':TEXT['2'][:8],'KEY_XDG_B':TEXT['2'][8:16],'KEY_DBUS_A':TEXT['3'][:8],'KEY_DBUS_B':TEXT['3'][8:16],'KEY_DBUS_C':TEXT['3'][16:24]}.items()}
 constants.update(MAX=2**64-1,INVALID=0xffffffff,SHORT=0xfffffffe,AGAIN=0xffffffed,EFFECT=0xfffffff0,GROW_WORK=0xffffffef,GROW_OUTPUT=0xffffffee)
 retained=(r/'native/binary_call_plan.hepta').read_bytes();assert sha256(retained).hexdigest()=='fc8624cc760735a0fdaea46fb5c7434c09cc1fe96d8b218d510a3858fe3305bc'
 raw,names,proof=support.compile_new(support.tools(a.hepta),retained,{'read64':'f1','get':'f2','put':'f3'},pseudo,constants,'runtime_host_service_collector_v1')
 proof.update(schema='hepta.runtime.host-service-collector.author.v1',aliases=names,constants=constants,original_service=support.identity(original),fixed_result_children=pure,original_probe_seconds=3,original_total_seconds=15,clock='CLOCK_MONOTONIC nanoseconds',literal_environment_replacement_order_preserved=True,original_initial_helper_environment_required=True,command_retry_delivers_retained_result_without_reexecution=True,native_effects={31:'CLOCK_MONOTONIC',36:'getuid',37:'fixed system IO/raw-command children',38:'Linux service result',39:'launchd service result'},whole_float_deadline_and_locale_domain_qualified=False,actual_collectors_and_public_host_qualified=False,author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 (out/'host_service_collector.hepta').write_bytes(raw);(out/'host_service_collector_composition.json').write_bytes(support.ENCODE(proof));(out/'complete.pseudo').write_text(pseudo)
 print(json.dumps({k:proof[k]for k in['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
