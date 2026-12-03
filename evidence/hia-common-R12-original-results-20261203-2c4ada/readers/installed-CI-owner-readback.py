import pathlib,hashlib,json,zipfile,struct,sys,time,stat
osroot=pathlib.Path("/Users/qianqi/HeptaRuntimeTasks/hia-R12-installed-original-artifact-20261203-2c4ada-v3")
out=pathlib.Path("/Users/qianqi/HeptaRuntimeTasks/hia-R12-installed-original-owner-decode-20261203-2c4ada-v1");out.mkdir(mode=0o700,exist_ok=False)
(out/"reader.py").write_text(sys.orig_argv[sys.orig_argv.index("-c")+1])
def sha(b):return hashlib.sha256(b).hexdigest()
def owner(data):
    if data[:8]!=b"HIACOR01" or len(data)<256:raise ValueError("owner magic/extent")
    w=struct.unpack_from("<32Q",data)
    if len(data)!=256+40*w[16]+48*w[18]:raise ValueError("owner section extent")
    if w[6]!=180 or w[7]!=3000000000 or w[5]!=w[4]+180000000000 or w[20]!=w[19]+3000000000:raise ValueError("original owner budget binding")
    return {"magic":"HIACOR01","status":w[1],"leader_returncode":w[9],"timed_out":w[10],"leader_observed_before_deadline":w[11],"final_scan_empty":w[12],"echild":w[13],"internal_failure":w[14],"external_signal":w[15],"cleanup_timeout":w[21],"leader_reaped":w[22],"remaining_processes":w[24],"work_seconds":(w[19]-w[4])/1e9,"cleanup_seconds":(w[23]-w[19])/1e9,"work_budget_seconds":w[6],"cleanup_budget_ns":w[7],"raw_words":list(w)}
def ident(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
p=osroot/"original-artifact.zip";st=p.lstat()
if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size!=316582213:raise ValueError("archive identity")
h=hashlib.sha256()
with p.open("rb") as a:
 while b:=a.read(1<<20):h.update(b)
if h.hexdigest()!="5ad012f9f8db2be3d89e1e21edb4c74ec60acb7d6d4becadb688af06a451fbb4":raise ValueError("archive SHA")
rb=(osroot/"READBACK.json").read_bytes()
if sha(rb)!="a884f90f5ba696af009a814171eb9127b280a0179a9aa7c873c972f2a1a7044e":raise ValueError("prior full original readback")
prefix="hia-current-campaign/acceptance/default-distribution/omitted/work-0/cold.native-cold/"
r={"schema":"hia.R12.installed-CI-original-owner-receipts.v1","run_id":47191671940,"job_id":144558561595,"artifact_id":15766874753,"archive_sha256":h.hexdigest(),"archive_identity":ident(st),"original_readback_sha256":sha(rb),"decoder_sha256":"beafef30ee26c86ae219d071e82221972f0b11e2f44b56a8bc80010b20e738e1","native_calls":0,"model_requests":0,"failure_upgraded_to_pass":False,"receipts":[]}
with zipfile.ZipFile(p) as z:
 for tag,n,size,pin in [("cold",prefix+"cold/process-owner.receipt",1144,"00f0057f70fabe8434318b1711b4fff3ed5e0083d58bd38f6788da2ffeb6c150"),("toolchain",prefix+"toolchain/process-owner.receipt",464,"dd766813825f567179381342d84ad6dd40db3d385a0b6e595321f5847c34d8f1")]:
  b=z.read(n)
  if len(b)!=size or sha(b)!=pin:raise ValueError("owner receipt differs "+tag)
  (out/(tag+".process-owner.receipt")).write_bytes(b)
  r["receipts"].append({"role":tag,"archive_member":n,"bytes":len(b),"sha256":sha(b),"decoded":owner(b)})
if ident(st)!=ident(p.lstat()):raise ValueError("archive changed")
raw=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode();(out/"REPORT.json").write_bytes(raw)
print(json.dumps({"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":sha(raw),"readback":r},sort_keys=True))
