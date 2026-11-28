"""Emit the fixed JobRecord syscall capability in HIA; GNU as is QA only."""
from pathlib import Path
import argparse,hashlib,json,stat,struct,types
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
_EXECUTED_PATH=Path(__file__).resolve()
_EXECUTED_BYTES=_EXECUTED_PATH.read_bytes()
CODE_SHA="7c445bbbe607452250adabaa9f74396ce122088453f76649be36a3170e6b2236"
ENGINE_SHA="b87e8dc66eaceedea87afdf922e1dc11cfc87df915f19bf0a8d757535bc98bcc"
FLAT_SHA="3252f8806e99014185a2000a8fcf84780ba3bd2838d642cf0cdcb43cfacfc08d"
RECORD_SHA="b5e3b417efafb5fd1f8fc539e22559f589f5ba7ece8af759fb92a4f3ae9cc55b"
def main():
 p=argparse.ArgumentParser();p.add_argument("--hepta",type=Path,required=True);p.add_argument("--source",type=Path,default=_EXECUTED_PATH.parents[2]);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 root=a.source.resolve(strict=True);out=a.output.absolute();assert not out.exists()
 names=("authoring/process_owner_v1/job_read_descriptor_author.py","scripts/process_job_read_descriptor_code.json","scripts/process_job_read_descriptor_engine.S","authoring/public_publication_v1/source_support.py","native/process_record.hepta","native/process_record_composition.json")
 def take(name):
  path=root/name;before=path.lstat();raw=path.read_bytes();after=path.lstat()
  fields=("st_dev","st_ino","st_mode","st_uid","st_gid","st_nlink","st_size","st_mtime_ns","st_ctime_ns")
  assert path.resolve()==path and stat.S_ISREG(before.st_mode) and before.st_nlink==1
  assert all(getattr(before,k)==getattr(after,k) for k in fields)
  return raw
 captured={n:take(n) for n in names}
 assert root/names[0]==_EXECUTED_PATH and captured[names[0]]==_EXECUTED_BYTES
 assert SHA(captured[names[1]])==CODE_SHA and SHA(captured[names[2]])==ENGINE_SHA and SHA(captured[names[4]])==RECORD_SHA
 record=json.loads(captured[names[1]]);flat=bytes.fromhex(record["flat_hex"]);entries={"create":0,"step":325,"child_ack":1589,"destroy":1751}
 assert type(record["flat_bytes"])is int and record["flat_bytes"]==len(flat)==1905
 assert record["flat_sha256"]==SHA(flat)==FLAT_SHA
 assert set(record["exports"])==set(entries) and all(type(record["exports"][k])is int and record["exports"][k]==v for k,v in entries.items())
 assert record["source_path"]==names[2] and record["source_sha256"]==ENGINE_SHA
 parser=json.loads(captured[names[5]]);assert parser["source_sha256"]==RECORD_SHA
 output=b"HPJREK01"+struct.pack("<7Q",64+len(flat),len(flat),entries["create"],entries["step"],entries["child_ack"],entries["destroy"],0)+flat
 assert len(output)==1969
 request=b"HPJREP01"+struct.pack("<QQ",1,0)
 pieces=[]
 for start in range(0,len(output),512):
  lines=["def part_"+str(len(pieces))+"(o:mutbuf) -> u64:"]
  end=min(start+512,len(output));at=start
  while at+8<=end:
   lines.append("    put(o, "+str(at)+", "+str(int.from_bytes(output[at:at+8],"little"))+")");at+=8
  while at<end:
   lines.append("    store(o, "+str(at)+", "+str(output[at])+")");at+=1
  lines.append("    return 0");pieces.append("\n".join(lines))
 entry="def entry(s:readbuf, o:mutbuf, w:mutbuf) -> u32:\n    if length(s) != 24:\n        return 4294967295\n"
 entry+="    if read(s, 0) != "+str(int.from_bytes(request[:8],"little"))+" or read(s, 8) != 1 or read(s, 16) != 0:\n        return 4294967295\n"
 entry+="    if length(o) < 1969:\n        return 4294967294\n"
 entry+="".join("    part_"+str(i)+"(o)\n"for i in range(len(pieces)))+"    return 1969\n"
 pseudo=entry+"\n\n"+"\n\n".join(pieces)+"\n"
 support=types.ModuleType("_job_read_descriptor_author_support");support.__file__=str(root/names[3])
 exec(compile(captured[names[3]],support.__file__,"exec"),support.__dict__)
 api=support.tools(a.hepta)
 raw,aliases,proof=support.compile_new(api,captured[names[4]],{"put":"f38","read":"f39"},pseudo,{},"runtime_process_job_read_descriptor_packer")
 assert all(take(n)==v for n,v in captured.items()) and _EXECUTED_PATH.read_bytes()==_EXECUTED_BYTES
 out.mkdir(mode=0o700)
 report={"schema":"hepta.runtime.process-job-read-descriptor-hia-packer.v1",**proof,"aliases":aliases,"source_bytes":len(raw),"source_sha256":SHA(raw),"engine_source_sha256":ENGINE_SHA,"code_record_sha256":CODE_SHA,"expected_flat_sha256":FLAT_SHA,"expected_flat_bytes":len(flat),"exports":entries,"expected_output_bytes":len(output),"expected_output_sha256":SHA(output),"request_hex":request.hex(),"source_files":{n:{"bytes":len(v),"sha256":SHA(v)}for n,v in captured.items()},"installed_assembler_required":False,"native_execution":False,"public_process_qualified":False}
 (out/"process_job_read_descriptor_packer.hepta").write_bytes(raw)
 (out/"process_job_read_descriptor_packer_composition.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
 (out/"complete.pseudo").write_text(pseudo)
 assert all(take(n)==v for n,v in captured.items()) and _EXECUTED_PATH.read_bytes()==_EXECUTED_BYTES
 print(json.dumps({k:report[k]for k in ("source_bytes","source_sha256","functions","blocks","operations","expected_output_bytes","expected_output_sha256")}),flush=True)
if __name__=="__main__":main()
