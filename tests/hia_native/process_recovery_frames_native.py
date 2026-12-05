#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay every retained frame control in each explicitly versioned request domain."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,struct,sys,time
ROOT=Path(__file__).resolve().parents[2]
SHA=lambda b:hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--manifest",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 source=ROOT/"tests/hia_native/process_hub_frames_native.py";raw=source.read_bytes()
 assert SHA(raw)=="afb6e69403d7066c02bb4934d929d94b0a308fb7a44b8fc74468b10cea8a241b"
 spec=importlib.util.spec_from_file_location("process_recovery_retained_frame_controls",source);old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
 sys.argv=[str(source),"--manifest",str(a.manifest),"--output",str(a.output/"retained-q001")];old.main()
 original_make=old.make
 def recovery_make(*args,**kwargs):
  before,wanted=original_make(*args,**kwargs);wire=bytearray(before);expected=bytearray(wanted)
  assert wire[1024:1032]==b"HPRWQ001";wire[1024:1032]=b"HPRWQ002"
  command_bytes=struct.unpack_from("<Q",wanted,8)[0];business_at=64+command_bytes+864
  assert expected[business_at:business_at+8]==b"HPRJB001"and struct.unpack_from("<Q",expected,business_at+64)[0]==1
  struct.pack_into("<Q",expected,business_at+64,2)
  inverse=bytearray(wire);inverse[1024:1032]=b"HPRWQ001";assert bytes(inverse)==before
  inverse=bytearray(expected);struct.pack_into("<Q",inverse,business_at+64,1);assert bytes(inverse)==wanted
  return bytes(wire),bytes(expected)
 old.make=recovery_make
 sys.argv=[str(source),"--manifest",str(a.manifest),"--output",str(a.output/"current-q002")];old.main()
 assert source.read_bytes()==raw
 reports={n:json.loads((a.output/n/"report.json").read_bytes())for n in ["retained-q001","current-q002"]}
 assert all(x["status"]=="PASS"and x["controls"]==75 for x in reports.values())
 report=dict(schema="hepta.runtime.process-recovery-frames.native.v1",status="PASS",complete_original_module=dict(path=str(source),bytes=len(raw),sha256=SHA(raw)),domains={n:{"controls":v["controls"],"report_sha256":SHA((a.output/n/"report.json").read_bytes())}for n,v in reports.items()},actual_controls=sum(v["controls"]for v in reports.values()),domain_adaptation="Only Q001 to Q002 magic and HPRJB001 mode1 to mode2; complete old case bodies and assertions unchanged",elapsed_seconds=time.monotonic()-start,public_process_business=False)
 (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
if __name__=="__main__":main()
