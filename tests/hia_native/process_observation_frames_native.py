#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute complete retained frame domains and the explicit record/observation domains."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,struct,sys,time
ROOT=Path(__file__).resolve().parents[2]
SHA=lambda b:hashlib.sha256(b).hexdigest()

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--manifest",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 source=ROOT/"tests/hia_native/process_hub_frames_native.py";raw=source.read_bytes()
 assert SHA(raw)=="afb6e69403d7066c02bb4934d929d94b0a308fb7a44b8fc74468b10cea8a241b"
 spec=importlib.util.spec_from_file_location("process_observation_complete_frame_controls",source);old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
 original_make=old.make;domains={}
 for kind in [1,2,3,4]:
  def versioned_make(*args,**kwargs):
   before,wanted=original_make(*args,**kwargs);wire=bytearray(before);expected=bytearray(wanted)
   assert wire[1024:1032]==b"HPRWQ001"
   wire[1024:1032]=("HPRWQ00"+str(kind)).encode()
   command_bytes=struct.unpack_from("<Q",wanted,8)[0];business_at=64+command_bytes+864
   assert expected[business_at:business_at+8]==b"HPRJB001"and struct.unpack_from("<Q",expected,business_at+64)[0]==1
   struct.pack_into("<Q",expected,business_at+64,kind)
   inverse=bytearray(wire);inverse[1024:1032]=b"HPRWQ001";assert bytes(inverse)==before
   inverse=bytearray(expected);struct.pack_into("<Q",inverse,business_at+64,1);assert bytes(inverse)==wanted
   return bytes(wire),bytes(expected)
  old.make=versioned_make
  name="q00"+str(kind)
  sys.argv=[str(source),"--manifest",str(a.manifest),"--output",str(a.output/name)];old.main()
  report=json.loads((a.output/name/"report.json").read_bytes());assert report["status"]=="PASS"and report["controls"]==75
  domains[name]=dict(controls=75,report_sha256=SHA((a.output/name/"report.json").read_bytes()))
 assert source.read_bytes()==raw
 report=dict(schema="hepta.runtime.process-observation-frames.native.v1",status="PASS",complete_original_module=dict(path=str(source),bytes=len(raw),sha256=SHA(raw)),domains=domains,actual_controls=300,domain_adaptation="Only complete eight-byte request tag and HPRJB001 mode; all original case bodies and assertions unchanged",elapsed_seconds=time.monotonic()-start,public_process_business=False)
 (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
if __name__=="__main__":main()
