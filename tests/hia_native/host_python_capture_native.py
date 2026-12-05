#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay complete original physical subprocess cases on the independent capture ABI."""
from pathlib import Path
from hashlib import sha256
import importlib.util,json,struct,sys,types
def apply(text,edits):
 for before,after in edits:assert text.count(before)==1,(before,text.count(before));text=text.replace(before,after,1)
 return text
def inverse(text,edits,raw):
 for before,after in reversed(edits):assert text.count(after)==1;text=text.replace(after,before,1)
 assert text.encode()==raw
def main():
 def arg(n):return Path(sys.argv[sys.argv.index("--"+n)+1])
 r=arg("runtime");out=arg("output");driver=r/"tests/hia_native/host_observation_command_driver.py";test=r/"tests/hia_native/host_observation_command_native.py"
 before=driver.read_bytes();oldtest=test.read_bytes()
 assert sha256(before).hexdigest()=="8634f0f8ad78aaa69018d9d7a15d0292a8b4932d8cff2a5456f908f97466e719"
 assert sha256(oldtest).hexdigest()=="6c2a40f44299ea5d0d799c3f966eee6cfdeafc040d86693252d6d902dad11b01"
 edits=[('getattr(self.lib,"host_observation_command_"+name)','getattr(self.lib,"host_python_capture_"+name)'),
 ('assert words[0]==WORD("HOBCRS01") and words[1]==1 and words[2]<=3 and words[11:]==(0,)*5','assert words[0]==WORD("HOPCRS01") and words[1]==1 and words[2]<=3 and words[11]==WORD("HPCERR01") and words[15]==0\n  if words[2]in(1,3):assert 0<words[12]<256 and 0<words[13]<=41 and words[14]<=1\n  else:assert words[12:15]==(0,0,0)')]
 changed=apply(before.decode(),edits);inverse(changed,edits,before)
 d=types.ModuleType("host_observation_command_driver");d.__file__=str(driver);exec(compile(changed,str(driver),"exec"),d.__dict__);original=d.Command
 class Capture(original):
  @staticmethod
  def request(argv,env,timeout_ns,stdin=None):
   wire=bytearray(original.request(argv,env,timeout_ns,stdin));seconds=timeout_ns/1e9;assert round(seconds*1e9)==timeout_ns
   struct.pack_into("<Q",wire,0,d.WORD("HOPCRQ01"));struct.pack_into("<d",wire,64,seconds)
   return bytes(wire)
 d.Command=Capture;sys.modules["host_observation_command_driver"]=d
 # Header word72 is a new closed enum; its former value1 is now a separately
 # qualified valid state. Value3 is the corresponding first refused enum value.
 test_edits=[('struct.pack_into("<Q",raw,off,1);invalid.append(bytes(raw))','struct.pack_into("<Q",raw,off,3 if off==72 else 1);invalid.append(bytes(raw))')]
 qualified=apply(oldtest.decode(),test_edits);inverse(qualified,test_edits,oldtest)
 scope={"__name__":"__main__","__file__":str(test)};exec(compile(qualified,str(test),"exec"),scope)
 report=json.loads((out/"report.json").read_bytes());assert report["status"]=="PASS"and report["actual_complete_raw_subprocess_cases"]==74 and report["malformed_requests"]==146
 assert driver.read_bytes()==before and test.read_bytes()==oldtest
 (out/"complete-original-qualification.py").write_bytes(oldtest);(out/"complete-original-driver.py").write_bytes(before)
 receipt={"schema":"hepta.runtime.host-python-capture.retained-physical.v1","passed":True,"original_cases":74,"malformed_controls":146,"complete_original_driver_and_test_inverse_exact":True,"driver_edits":edits,"test_edits":test_edits,"new_header_word72_valid_cache_selectors":[0,1,2],"original_old_ABI_rejection_gate_separately_retained":True,"original_report_sha256":sha256((out/"report.json").read_bytes()).hexdigest(),"public_host_qualified":False}
 (out/"profile.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n");print(json.dumps(receipt),flush=True)
if __name__=="__main__":main()
