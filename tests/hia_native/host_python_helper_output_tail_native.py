#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check every original positive root tail and replay all complete calls with extra capacity."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,struct,sys,time
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
class Arena:
 def __init__(self,raw):
  self.n=len(raw);self.b=ctypes.create_string_buffer(self.n+64);self.p=ctypes.addressof(self.b)+32;ctypes.memset(self.p-32,0x59,32);ctypes.memmove(self.p,raw,self.n);ctypes.memset(self.p+self.n,0xd3,32)
 def raw(self):
  assert ctypes.string_at(self.p-32,32)==b"\x59"*32 and ctypes.string_at(self.p+self.n,32)==b"\xd3"*32
  return ctypes.string_at(self.p,self.n)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","original","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 oldraw=(a.original/"report.json").read_bytes();old=json.loads(oldraw);assert old["passed"] and old["cases"]==20862
 assert sum(old["native_calls_by_role"].values())==345902 and old["native_calls_by_role"]==old["complete_independent_three_buffer_replays_by_role"]
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 m=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);assert PIN(m.source_path.read_bytes())==old["sources"]["0"]
 archive=a.original/"complete-three-buffer-calls.bin.gz";before=archive.stat();original_digest=hashlib.sha256();extra_digest=hashlib.sha256();records=positive=0;roles={};extension=bytes(range(31))
 out=gzip.open(a.output/"complete-extended-positive-three-buffer-calls.bin.gz","xb",compresslevel=1)
 try:
  with gzip.open(archive,"rb")as f:
   while header:=f.read(40):
    assert len(header)==40;role,ni,no,nw,wanted=struct.unpack("<5Q",header);raw=f.read(ni);ob=f.read(no);wb=f.read(nw);oa=f.read(no);wa=f.read(nw)
    assert len(raw)==ni and len(ob)==len(oa)==no and len(wb)==len(wa)==nw
    for part in[header,raw,ob,wb,oa,wa]:original_digest.update(part)
    roles[str(role)]=roles.get(str(role),0)+1;records+=1
    if role==0 and wanted<0xffff0000:
     assert 32<=wanted<=no and oa[wanted:]==ob[wanted:],("original untouched tail",records,wanted,no)
     expected_o=oa+extension;s=Arena(raw);o=Arena(ob+extension);w=Arena(wb);code=m._entry(s.p,s.n,o.p,o.n,w.p,w.n)
     actual_o=o.raw();actual_w=w.raw();assert code==wanted and s.raw()==raw and actual_o==expected_o and actual_w==wa,("complete extended capacity replay",records,code,wanted)
     for part in[PACK([role,ni,no+len(extension),nw,code]),raw,ob+extension,wb,actual_o,actual_w]:out.write(part);extra_digest.update(part)
     positive+=1
     if positive%4000==0:print(json.dumps({"full_original_positive_calls":positive,"original_calls_scanned":records}),flush=True)
 finally:out.close()
 after=archive.stat();assert(before.st_size,before.st_ino,before.st_mtime_ns)==(after.st_size,after.st_ino,after.st_mtime_ns)
 assert roles==old["native_calls_by_role"]and positive==old["cases"]and records==345902
 assert original_digest.hexdigest()==old["complete_uncompressed_calls_sha256"]
 report={"schema":"hepta.runtime.host-python-helper-command.complete-output-tail.v1","passed":True,"all_original_calls_scanned":records,"all_original_complete_cases":positive,"all_original_output_tails_compared_to_before_buffers":True,"all_positive_root_calls_independently_replayed_with_extra_output_capacity":True,"extra_output_bytes":31,"extra_bytes_hex":extension.hex(),"entire_input_output_workspace_and_guard_comparisons":True,"full_extended_three_buffer_archive_uncompressed_sha256":extra_digest.hexdigest(),"original_complete_archive_uncompressed_sha256":original_digest.hexdigest(),"original_report":PIN(oldraw),"no_original_case_width_or_budget_reduced":True,"original_v1_tautological_tail_assertion_not_counted_as_coverage":True,"elapsed_seconds":time.monotonic()-started,"whole_public_Host_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True);m.close()
if __name__=="__main__":main()
