import pathlib,json,hashlib,os,re,struct,stat
root=pathlib.Path("/home/qq/HeptaRuntimeTasks/hia-R12-current-installed-ai395-20261203-2c4ada-v1")
out=pathlib.Path("/home/qq/HeptaRuntimeTasks/hia-R12-installed-failure-readback-ai395-20261203-2c4ada-v1");out.mkdir(mode=0o700,exist_ok=False)
r={"schema":"hia.R12.actual-installed-native-owner-failure-readback.v1","native_calls":0,"model_requests":0,"rerun":False,"receipts":[]}
for p in sorted((root/"campaign/acceptance/default-distribution").rglob("process-owner.receipt")):
 s=p.lstat()
 if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size>1<<20:raise ValueError("owner identity")
 b=p.read_bytes()
 if b[:8]!=b"HIACOR01" or len(b)<256:raise ValueError("owner magic")
 w=struct.unpack_from("<32Q",b)
 if len(b)!=256+40*w[16]+48*w[18] or w[6]!=180 or w[7]!=3000000000 or w[5]!=w[4]+180000000000 or w[20]!=w[19]+3000000000:raise ValueError("owner original extent/budget")
 rel=p.relative_to(root).as_posix()
 r["receipts"].append({"path":rel,"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"status":w[1],"leader_returncode":w[9],"timed_out":w[10],"leader_observed_before_deadline":w[11],"final_scan_empty":w[12],"echild":w[13],"internal_failure":w[14],"external_signal":w[15],"cleanup_timeout":w[21],"leader_reaped":w[22],"remaining_processes":w[24],"work_seconds":(w[19]-w[4])/1e9,"cleanup_seconds":(w[23]-w[19])/1e9,"raw_words":list(w)})
p=root/"campaign/acceptance/default-distribution/omitted/work-0/release.observer/native-owner.exec.trace"
b=p.read_bytes();text=b.decode();lines=text.splitlines();(out/"release.native-owner.exec.trace").write_bytes(b)
r["trace"]={"path":str(p),"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"lines":len(lines),"execve_lines":[l for l in lines if "execve(" in l],"last_lines":lines[-50:],"nonzero_exit_lines":[l for l in lines if "+++ exited with " in l and "+++ exited with 0 +++" not in l]}
release=root/"campaign/acceptance/default-distribution/omitted/work-0/release"
r["native_roots"]=[]
for name in ("hia-source-build","hia-result-value.core.bin","hia-result-value","hia-program-llvm","hia-native-distribution"):
 matches=[]
 for p in release.rglob(name+"*"):
  if p.is_file():
   s=p.lstat();b=p.read_bytes();matches.append({"path":p.relative_to(root).as_posix(),"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()})
 r["native_roots"].append({"prefix":name,"matches":matches})
raw=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode();(out/"REPORT.json").write_bytes(raw)
print(json.dumps({"report":str(out/"REPORT.json"),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"receipts":r["receipts"],"trace":{k:v for k,v in r["trace"].items() if k!="execve_lines"},"execve_count":len(r["trace"]["execve_lines"]),"execve_tail":r["trace"]["execve_lines"][-12:],"native_roots":r["native_roots"]},sort_keys=True))
