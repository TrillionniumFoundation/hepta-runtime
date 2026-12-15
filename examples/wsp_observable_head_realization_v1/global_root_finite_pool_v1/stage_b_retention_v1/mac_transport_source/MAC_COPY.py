"""One readonly SSH byte transfer of already retained archives to controller scratch."""
from pathlib import Path
import hashlib,json,os,resource,shlex,signal,subprocess,sys,time,traceback
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def enc(x):return json.dumps(x,sort_keys=True,separators=(",",":")).encode()+b"\n"
def need(x,m):
 if not x:raise ValueError(m)
def save(root,n,b):
 with (root/n).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def main():
 start=time.monotonic();os.umask(0o077);resource.setrlimit(resource.RLIMIT_CPU,(15,15))
 raw=sys.stdin.buffer.read(32769);need(len(raw)<=32768 and hashlib.sha256(raw).hexdigest()==sys.argv[1],"fixed transfer packet")
 packet=json.loads(raw);c=packet["config"];code=packet["remote_source"]
 need(hashlib.sha256(code.encode()).hexdigest()==packet["remote_source_sha256"],"fixed remote reader")
 root=Path(c["destination"]);need(root==Path("/tmp/wsp_root12_B_retention_20261215_5177_v1"),"fixed fresh destination")
 root.mkdir(mode=0o700,exist_ok=False);save(root,"PACKET.json",raw)
 save(root,"INTENT.json",enc({"no_science":True,"possible_SSH_sessions":1,"remote_readonly":True,"maximum_binary_bytes":c["maximum_binary_bytes"],"no_retry":True}))
 command=shlex.join([c["remote_python"],"-I","-B","-c",code,json.dumps(c,separators=(",",":"))])
 args=["/usr/bin/ssh","-o","BatchMode=yes","-o","ConnectTimeout=10","-o","ConnectionAttempts=1","-o","LogLevel=ERROR","rog-ts",command]
 child=None
 try:
  with (root/"TRANSFER.stream").open("xb") as out,(root/"SSH.stderr").open("xb") as err:
   child=subprocess.Popen(args,stdout=out,stderr=err,start_new_session=True)
   try:rc=child.wait(timeout=max(0.,start+45-time.monotonic()))
   except subprocess.TimeoutExpired:
    os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=5);raise TimeoutError("one readonly SSH deadline")
   out.flush();err.flush();os.fsync(out.fileno());os.fsync(err.fileno())
  need(rc==0 and child.poll() is not None,"SSH success/reaped")
  stream=root/"TRANSFER.stream";need(stream.stat().st_size==c["maximum_binary_bytes"]+8*len(c["archives"]),"exact framed bytes")
  kept={}
  with stream.open("rb") as f:
   for name,pin in sorted(c["archives"].items()):
    n=int.from_bytes(f.read(8),"big");need(n==pin["bytes"],"exact frame")
    b=f.read(n);need(ident(b)=={k:pin[k] for k in ("bytes","sha256")},"whole archive SHA")
    save(root,name,b);kept[name]={"path":str(root/name),**ident(b)}
   need(f.read(1)==b"","EOF")
  receipt={"status":"COPIED_ALL_THREE_EXACT_ARCHIVES","copied":kept,"wall_seconds":time.monotonic()-start,"SSH_sessions":1,"exit_code":rc,"reaped":True,"science_calls":0,"array_decodes":0,"no_retry":True}
  save(root,"RESULTS.json",enc(receipt));print(json.dumps(receipt),flush=True)
 except BaseException:
  if child is not None and child.poll() is None:
   os.killpg(child.pid,signal.SIGKILL)
   try:child.wait(timeout=5)
   except BaseException:pass
  save(root,"FAILURE.json",enc({"traceback":traceback.format_exc(),"partial_bytes_retained":True,"no_retry":True,"science_calls":0}));raise
if __name__=="__main__":main()
