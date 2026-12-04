"""Create bounded, reversible ASCII carriers for one fully read official data artifact."""
from pathlib import Path
import base64,hashlib,json,os,time
ROOT=Path("/tmp/runtime-bytes-fragment-actual-47396393044")
EXPECTED={"bytes":13915355,"sha256":"0d7a6fb8f14fbe4778f30f167b8c80e42f6eab04719b2bd36aec73a4ddac2de7"}
def pin(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
         "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def main():
 start=time.monotonic_ns();dst=ROOT/"carrier";dst.mkdir(mode=0o700,exist_ok=False)
 before=(ROOT/"original.zip").stat();total=0;whole=hashlib.sha256();rows=[]
 with (ROOT/"original.zip").open("rb") as source:
  while raw:=source.read(480<<10):
   assert time.monotonic_ns()-start<60_000_000_000
   encoded=base64.b64encode(raw)+b"\n";assert len(encoded)<700<<10
   name="%04d.b64"%len(rows)
   with (dst/name).open("xb") as f:f.write(encoded);f.flush();os.fsync(f.fileno())
   assert base64.b64decode(encoded,validate=False)==raw
   rows.append({"index":len(rows),"offset":total,"name":name,"raw":pin(raw),"encoded":pin(encoded)})
   whole.update(raw);total+=len(raw)
 assert total==EXPECTED["bytes"] and whole.hexdigest()==EXPECTED["sha256"] and (ROOT/"original.zip").stat()==before
 index={"schema":"hepta.data.lossless-original-zip-carrier.v1","artifact_id":15873476894,
        "actual_run":47396393044,"original":EXPECTED,"raw_block_limit":512<<10,"actual_raw_block":480<<10,
        "ascii_block_limit":700<<10,"parts":rows,"elapsed_ns":time.monotonic_ns()-start,
        "contains_only_data":True,"native_programs_executed":False}
 raw=(json.dumps(index,sort_keys=True,indent=2)+"\n").encode()
 with (ROOT/"carrier-index.json").open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 print(json.dumps({"index":pin(raw),"parts":len(rows),"bytes":total,"elapsed_ns":time.monotonic_ns()-start}))
if __name__=="__main__":main()
