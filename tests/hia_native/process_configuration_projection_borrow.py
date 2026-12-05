#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain whole Host controls; add complete RuntimeConfig and hosts-map borrowed domains."""
from pathlib import Path
import argparse,hashlib,json,sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
SHA=lambda b:hashlib.sha256(b).hexdigest()
from tests.hia_native.process_configuration_projection_native import hosts_member
PINS={"mechanical":("process_host_projection_bridge_native.py","cc18e3d765f3637718ee7f84f95e09216eda585d7dfe90d68cf7b2957d7ecb1e"),
      "actual":("process_host_projection_actual.py","8778919e386b0e33ce9113f377368fd420578c77de545ca57bef115277336110")}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--mode",choices=list(PINS),required=True);p.add_argument("arguments",nargs=argparse.REMAINDER);a=p.parse_args()
 name,digest=PINS[a.mode];source=ROOT/"tests/hia_native"/name;raw=source.read_bytes();assert SHA(raw)==digest
 text=raw.decode();changes=[]
 def replace(before,after):
  nonlocal text
  assert text.count(before)==1,(before[:100],text.count(before));text=text.replace(before,after,1);changes.append(dict(before=before,after=after))
 if a.mode=="mechanical":
  replace('ROOT/"scripts/runtime_mcp_process_host_bridge.S"','ROOT/"scripts/runtime_mcp_process_configuration_bridge.S"')
  before="from tests.hia_native.process_host_projection_native import host_nodes,frame\n"
  replace(before,before+'''_retained_host_frame=frame
def frame(arena,opaque,kind):
 if kind in [3,4]:return (b"HCFCPQ01"if kind==3 else b"HCFMPQ01")+struct.pack("<QQ",opaque,len(arena))+arena
 return _retained_host_frame(arena,opaque,kind)
''')
  before='   req=b"HCFHBQ01"+pure_request[:8]+PACK(opaque,*b.tokens) if request is None else request\n'
  replace(before,'   req=(b"HCFCBQ01" if kind==3 else b"HCFMBQ01" if kind==4 else b"HCFHBQ01")+pure_request[:8]+PACK(opaque,*b.tokens) if request is None else request\n')
  before="  ctypes.pythonapi.PyBuffer_Release(ctypes.byref(view));mm.close()\n"
  extra='''  for oc in [0,1,31,32,63,64,4096]:
   run("configuration-output-"+str(oc),kind=3,opaque=0,outcap=oc)
  for wc in [0,1,needed-1,needed,needed+1024]:
   run("configuration-workspace-"+str(wc),kind=3,opaque=0,workcap=wc)
  for q in [2<<20,8<<20]:run("configuration-relocated-"+str(q),kind=3,opaque=0,q=q)
  full=b"HCFCBQ01"+b"HCFCPQ01"+PACK(0,19,23)
  for label,wire in [("old-selector",b"HCFCBQ01"+b"HCFHPQ02"+PACK(node,19,23)),("old-domain",b"HCFHBQ01"+b"HCFCPQ01"+PACK(0,19,23)),("opaque",full[:16]+PACK(node)+full[24:]),("swapped",full[:24]+PACK(23,19)),("zero",full[:24]+PACK(0,23)),("short",full[:-1]),("long",full+b"x")]:
   run("configuration-"+label,kind=3,opaque=0,request=wire,preinvalid=True)
'''
  extra+='''  for oc in [0,1,31,32,63,64,4096]:
   run("hosts-output-"+str(oc),kind=4,opaque=0,outcap=oc)
  for wc in [0,1,needed-1,needed,needed+1024]:
   run("hosts-workspace-"+str(wc),kind=4,opaque=0,workcap=wc)
  for q in [2<<20,8<<20]:run("hosts-relocated-"+str(q),kind=4,opaque=0,q=q)
  full=b"HCFMBQ01"+b"HCFMPQ01"+PACK(0,19,23)
  for label,wire in [("old-selector",b"HCFMBQ01"+b"HCFHPQ02"+PACK(node,19,23)),("configuration-selector",b"HCFMBQ01"+b"HCFCPQ01"+PACK(0,19,23)),("old-domain",b"HCFHBQ01"+b"HCFMPQ01"+PACK(0,19,23)),("configuration-domain",b"HCFCBQ01"+b"HCFMPQ01"+PACK(0,19,23)),("opaque",full[:16]+PACK(node)+full[24:]),("swapped",full[:24]+PACK(23,19)),("zero",full[:24]+PACK(0,23)),("short",full[:-1]),("long",full+b"x")]:
   run("hosts-"+label,kind=4,opaque=0,request=wire,preinvalid=True)
'''
  replace(before,extra+before)
 else:
  before=" class Session(lease.Session):\n"
  replace(before," configurations=[];hosts_maps=[]\n"+before)
  before="  def host(self,name,tokens=None,opaque=None,magic=b\"HCFHPQ02\"):\n"
  extra='''  def configuration(self,pair,expected):
   code,body=self.wire(18,b"HCFCBQ01"+b"HCFCPQ01"+PACK(0,*pair))
   assert code==64 and len(body)==64+len(expected) and WORD(body,32)>=128
   assert body==b"HCFHPR01"+PACK(0,len(expected),0,WORD(body,32),3,0,0)+expected
   configurations.append(dict(pid=self.native_pid,bytes=len(expected),sha256=SHA(expected),owner_token=pair[0],legacy_token=pair[1]))
   return body
  def hosts_map(self,pair,expected_config):
   expected=_whole_hosts(expected_config.decode())
   code,body=self.wire(18,b"HCFMBQ01"+b"HCFMPQ01"+PACK(0,*pair))
   assert code==64 and len(body)==64+len(expected) and WORD(body,32)>=128
   assert body==b"HCFHPR01"+PACK(0,len(expected),0,WORD(body,32),4,0,0)+expected
   hosts_maps.append(dict(pid=self.native_pid,bytes=len(expected),sha256=SHA(expected),owner_token=pair[0],legacy_token=pair[1]))
   return body
'''
  replace(before,extra+before)
  before='   fds=lease.fd_observation(s.native_pid);locks=lease.lock_pair(state)\n'
  replace(before,'   complete_config=observed["serialized"].encode()\n   full_before=s.configuration(first["a-isolated"][2],complete_config)\n   hosts_before=s.hosts_map(first["a-isolated"][2],complete_config)\n'+before)
  before='    assert code==0xffffffff and not got;refusals+=1\n'
  replace(before,before+'    code,got=s.wire(18,b"HCFCBQ01"+b"HCFCPQ01"+PACK(0,*tokens));assert code==0xffffffff and not got;refusals+=1\n    code,got=s.wire(18,b"HCFMBQ01"+b"HCFMPQ01"+PACK(0,*tokens));assert code==0xffffffff and not got;refusals+=1\n')
  before='   unknown=s.query(4,b"missing")\n'
  extra='''   for request in [b"HCFCBQ01"+b"HCFHPQ02"+PACK(node,*pair),b"HCFHBQ01"+b"HCFCPQ01"+PACK(0,*pair),b"HCFCBQ01"+b"HCFCPQ01"+PACK(node,*pair),b"HCFCBQ01"+b"HCFCPQ01"+PACK(0,*pair)+b"x"]:
    code,got=s.wire(18,request);assert code==0xffffffff and not got;refusals+=1
'''
  extra+='''   for request in [b"HCFMBQ01"+b"HCFHPQ02"+PACK(node,*pair),b"HCFHBQ01"+b"HCFMPQ01"+PACK(0,*pair),b"HCFCBQ01"+b"HCFMPQ01"+PACK(0,*pair),b"HCFMBQ01"+b"HCFCPQ01"+PACK(0,*pair),b"HCFMBQ01"+b"HCFMPQ01"+PACK(node,*pair),b"HCFMBQ01"+b"HCFMPQ01"+PACK(0,*pair)+b"x"]:
    code,got=s.wire(18,request);assert code==0xffffffff and not got;refusals+=1
'''
  replace(before,extra+before)
  before='   assert lease.descriptor_identity(lease.fd_observation(s.native_pid))==lease.descriptor_identity(fds)\n'
  replace(before,'   assert s.configuration(pair,complete_config)==full_before\n   assert s.hosts_map(pair,complete_config)==hosts_before\n'+before)
  before='   assert lease.lock_pair(renamed)==locks and list(state.iterdir())==[]\n'
  replace(before,'   assert s.configuration(pair,complete_config)==full_before\n   assert s.hosts_map(pair,complete_config)==hosts_before\n'+before)
  before='   reopened.close();lease.write(reopened.folder/"trace.json",lease.trace(reopened.folder/"stderr"))\n'
  replace(before,'   reopened.configuration(reopened.projection("a-isolated"),original(100,alternate)["serialized"].encode())\n   reopened.hosts_map(reopened.projection("a-isolated"),original(100,alternate)["serialized"].encode())\n'+before)
  before='  absent.close()\n'
  replace(before,'  code,body=absent.wire(18,b"HCFCBQ01"+b"HCFCPQ01"+PACK(0,1,2));assert code==0xffffffff and not body;refusals+=1\n  code,body=absent.wire(18,b"HCFMBQ01"+b"HCFMPQ01"+PACK(0,1,2));assert code==0xffffffff and not body;refusals+=1\n'+before)
  before='  lease.write(a.output/"report.json",report);print(json.dumps({k:v for k,v in report.items() if k!="scenes"},sort_keys=True),flush=True)\n'
  replace(before,'  assert len(configurations)==8 and len(hosts_maps)==8\n  report.update(complete_original_configuration_serializations=configurations,complete_original_hosts_map_serializations=hosts_maps,complete_configuration_strict_pair=True)\n'+before)
 inverse=text
 for row in reversed(changes):
  assert inverse.count(row["after"])==1
  inverse=inverse.replace(row["after"],row["before"],1)
 assert inverse.encode()==raw,"whole original controls inverse"
 args=a.arguments[1:]if a.arguments[:1]==["--"]else a.arguments
 assert "--output"in args;out=Path(args[args.index("--output")+1])
 ns={"__name__":"_retained_configuration_projection_"+a.mode,"__file__":str(source),"_whole_hosts":hosts_member}
 exec(compile(text,str(source),"exec"),ns)
 sys.argv=[str(source),*args];ns["main"]()
 assert source.read_bytes()==raw
 p=out/"report.json";report=json.loads(p.read_bytes());assert report["status"]=="PASS"
 proof=dict(schema="hepta.runtime.configuration-projection.complete-retained-controls.v1",mode=a.mode,original_source=dict(path=str(source),bytes=len(raw),sha256=SHA(raw)),whole_original_inverse_exact=True,changes=changes,original_test_bodies_preserved=True,new_protocol_only=["HCFCBQ01/HCFCPQ01","HCFMBQ01/HCFMPQ01"],actual_registered_public_handler=False,report=dict(path=str(p),bytes=p.stat().st_size,sha256=SHA(p.read_bytes())))
 (out/"whole-source-proof.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
 print(json.dumps(dict(status="PASS",mode=a.mode,whole_original_inverse_exact=True,report_sha256=proof["report"]["sha256"])),flush=True)
if __name__=="__main__":main()
