import os,sys,json,hashlib,tarfile,resource,signal,stat
base="/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install"
arc="/home/qian-qi/wsp_python312_single_elf_restore_20261215_5177_v1/cpython-3.12.16+20261211-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456));resource.setrlimit(resource.RLIMIT_CPU,(20,21));os.sched_setaffinity(0,{0});signal.alarm(25)
raw=open(arc,"rb").read();assert len(raw)==12582912 and hashlib.sha256(raw).hexdigest()=="9a7e79e5f88d7297f72e4c12cf345592580c7ce3c8aff574813f2ae43f940ef7"
dyn=base+"/python/lib/python3.12/lib-dynload"
out={"schema":"wsp.python312.partial-runtime-readonly.v1","network":0,"writes":0,"children":0,"models":0,"dynload_exists":os.path.isdir(dyn),"dynload_files":[],"prefix_complete_files":[],"prefix_dirs":0,"prefix_symlinks":0,"incomplete_member":None}
if os.path.isdir(dyn):
 for n in sorted(os.listdir(dyn)):
  p=dyn+"/"+n;s=os.lstat(p)
  out["dynload_files"].append({"name":n,"bytes":s.st_size,"type":stat.S_IFMT(s.st_mode),"mode":oct(stat.S_IMODE(s.st_mode))})
seen=0;total=0
try:
 with tarfile.open(arc,mode="r|gz") as tf:
  for m in tf:
   seen+=1;assert seen<=20000 and m.size<=33554432
   if m.isdir():out["prefix_dirs"]+=1;continue
   if m.issym() or m.islnk():out["prefix_symlinks"]+=1;continue
   assert m.isfile()
   h=hashlib.sha256();n=0;f=tf.extractfile(m)
   try:
    while True:
     b=f.read(1048576)
     if not b:break
     n+=len(b);total+=len(b);assert total<=536870912;h.update(b)
   except (EOFError,tarfile.ReadError):
    out["incomplete_member"]={"name":m.name,"declared":m.size,"read":n};raise
   assert n==m.size
   path=base+"/"+m.name
   try:s=os.lstat(path);present=stat.S_ISREG(s.st_mode)
   except FileNotFoundError:present=False;s=None
   same=False
   if present and s.st_size==m.size:
    with open(path,"rb") as g:same=hashlib.file_digest(g,"sha256").hexdigest()==h.hexdigest()
   out["prefix_complete_files"].append({"name":m.name,"bytes":n,"sha256":h.hexdigest(),"present_regular":present,"same_bytes":same})
except (EOFError,tarfile.ReadError) as e:out["prefix_eof_type"]=type(e).__name__
out["members_seen"]=seen;out["complete_files"]=len(out["prefix_complete_files"]);out["complete_payload_bytes"]=sum(x["bytes"] for x in out["prefix_complete_files"]);print(json.dumps(out,sort_keys=True))
