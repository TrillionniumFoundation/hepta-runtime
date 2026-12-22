import hashlib,io,json,os,resource,signal,stat,time,zipfile
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CPU,(5,6));resource.setrlimit(resource.RLIMIT_AS,(128*1024**2,)*2);resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024**2,)*2);resource.setrlimit(resource.RLIMIT_NOFILE,(32,32))
signal.signal(signal.SIGALRM,lambda *_: (_ for _ in ()).throw(TimeoutError('pack wall')));signal.alarm(15)
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});start=time.monotonic();cpu=time.process_time()
root=Path('/home/qian/HeptaWspRead49X230Build0b80V1');out=Path('/home/qian/HeptaWspRead49X230BuildArchive0b80V1');out.mkdir(mode=0o700)
expected=json.loads("{\"RESULT.json\":{\"bytes\":14187,\"sha256\":\"e9b2ddf5a6b7f1bbcb2e4ce70b6faccc2f64e76678985c716ea67bdd1fa96f6f\"},\"TEMPORARY_TARGET_RETIREMENT.json\":{\"bytes\":371,\"sha256\":\"74660ca8f375dfdb4893ac57bd23d650bc8f2ee2e45b03dc8addd7d79c50094f\"},\"ORIGINAL_BUILD_GROUP_BEFORE_CLEANUP.json\":{\"bytes\":301,\"sha256\":\"42079efd883969d02157a4d0d9a64924ee26b394b400705db2335c80ece7526a\"},\"INPUTS_BEFORE.json\":{\"bytes\":1684,\"sha256\":\"81b23bcecb0bfc0548fb756562fff74203aa6e456447098ac3465443a2c872a6\"},\"INPUTS_AFTER.json\":{\"bytes\":1684,\"sha256\":\"81b23bcecb0bfc0548fb756562fff74203aa6e456447098ac3465443a2c872a6\"},\"EXECUTION_CLAIM.json\":{\"bytes\":168,\"sha256\":\"7dc929284877cb7fc7656f7cb398a7ebd580d99ee0034b649f89e11be802a1f4\"},\"TEMPORARY_TARGET_MANIFEST.json\":{\"bytes\":660042,\"sha256\":\"24415827f10edbad1af6af292c7f13ab13e7d56fbb32df125eec0971f846599b\"},\"BUILD.stderr\":{\"bytes\":9796,\"sha256\":\"78b2804210dceb33119c8c7ac4180e129233478044abbd4d283c4f668b8b103b\"},\"BUILD.stdout\":{\"bytes\":0,\"sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"}}")
assert len(expected)==9
buf=io.BytesIO();total=0;rows=[]
with zipfile.ZipFile(buf,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 for name,pin in sorted(expected.items()):
  fd=os.open(root/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
  try:
   s=os.fstat(fd);assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size==pin['bytes'] and s.st_size<=1024**2
   with os.fdopen(fd,'rb',closefd=False) as f:b=f.read(1024**2+1)
   e=os.fstat(fd);assert (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(e.st_dev,e.st_ino,e.st_size,e.st_mtime_ns,e.st_ctime_ns)
   assert len(b)==pin['bytes'] and hashlib.sha256(b).hexdigest()==pin['sha256'];total+=len(b);assert total<=2*1024**2
   z.writestr(name,b);rows.append({'path':name,**pin})
  finally:os.close(fd)
b=buf.getvalue();assert len(b)<=2*1024**2
name='X230_F64_BUILD_COMPLETE_EVIDENCE.zip'
with (out/name).open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
result={'schema':'wsp.saved-build-evidence-pack.v1','completed':True,'archive':{'path':str(out/name),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()},'members':rows,'original_bytes':total,'CPU_before_receipt':time.process_time()-cpu,'wall_before_receipt':time.monotonic()-start,'binary_reads':0,'compiler_calls':0,'model_calls':0}
r=(json.dumps(result,sort_keys=True,indent=2)+chr(10)).encode()
assert len(r)<=65536 and len(b)+len(r)<=3*1024**2
with (out/'PACK_RESULT.json').open('xb') as f:f.write(r);f.flush();os.fsync(f.fileno())
for d in (out,out.parent):
 fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
print(json.dumps(result,sort_keys=True),flush=True)
assert time.monotonic()-start<15 and time.process_time()-cpu<5
signal.alarm(0)
