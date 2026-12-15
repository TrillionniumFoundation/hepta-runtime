"""Byte-only preservation of the completed Stage B; no data semantics."""
from pathlib import Path
import hashlib,io,json,os,resource,signal,stat,sys,time,traceback,zipfile
def need(x,m):
    if not x:raise ValueError(m)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def enc(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()+b"\n"
def sync(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def write(out,n,b):
    p=out/n
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    sync(out);return ident(b)
def stamp(s):return (s.st_dev,s.st_ino,s.st_nlink,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read(p,pin=None):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=1024*1024,"bounded regular original")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(1024*1024+1)
        need(stamp(st)==stamp(os.fstat(fd))==stamp(p.lstat()),"stable original")
        if pin is not None:need(ident(b)==pin,"expected original identity")
        return b,":".join(map(str,(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)))
    finally:os.close(fd)
def pack(rows):
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for n,b in sorted(rows.items()):
            zi=zipfile.ZipInfo(n,(1980,1,1,0,0,0));zi.create_system=3;zi.external_attr=0o100600<<16
            zi.compress_type=zipfile.ZIP_STORED if n.endswith(".gz") else zipfile.ZIP_DEFLATED
            z.writestr(zi,b)
    raw=out.getvalue()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(len(z.infolist())==len(rows) and set(z.namelist())==set(rows),"archive members exact")
        for n,b in rows.items():need(z.read(n)==b,"CRC and complete member bytes")
    return raw
def main():
    begin=time.monotonic();cpu=time.process_time();os.umask(0o077)
    need(1 in os.sched_getaffinity(0),"separate available metadata CPU1");os.sched_setaffinity(0,{1})
    resource.setrlimit(resource.RLIMIT_AS,(128*1024**2,)*2);resource.setrlimit(resource.RLIMIT_CPU,(10,10));signal.alarm(20)
    raw=sys.stdin.buffer.read(8193);need(len(raw)<=8192 and hashlib.sha256(raw).hexdigest()==sys.argv[1],"fixed config")
    c=json.loads(raw);root=Path(c["original_root"]);out=Path(c["output_root"])
    need(root.name=="stage_b_attempt_v1" and out.name=="stage_b_retention_v1" and root.parent==out.parent,"bound sibling paths")
    out.mkdir(mode=0o700,exist_ok=False);sync(out.parent);write(out,"CONFIG.json",raw)
    cache={};versions={}
    def get(n,pin=None):
        if n not in cache:cache[n],versions[n]=read(root/n,pin)
        elif pin is not None:need(ident(cache[n])==pin,"cached identity")
        return cache[n]
    try:
        owner=json.loads(get("OWNER_RESULT.json",c["owner"]));need(owner["status"]=="CHILD_SUCCEEDED" and owner["reaped"] and owner["exit_code"]==0,"reaped original")
        done=json.loads(get("evidence/COMPLETE.json",c["complete"]))
        m=json.loads(get("evidence/MANIFEST.json",done["manifest"]))
        need(done["results"]==c["results"]==m["files"]["RESULTS.json"] and len(m["files"])==171,"original complete/manifest")
        expected={**{"evidence/"+n:p for n,p in m["files"].items()},"evidence/MANIFEST.json":done["manifest"],
          "evidence/COMPLETE.json":c["complete"],"OWNER_RESULT.json":c["owner"],
          "OWNER_INTENT.json":None,"CHILD_STARTED.json":None,"science.stdout":None,"science.stderr":None}
        obs=set()
        for p in root.rglob("*"):
            need(not p.is_symlink(),"no symlinks")
            if p.is_file():obs.add(p.relative_to(root).as_posix())
        need(obs==set(expected) and len(obs)==178,"all original files exact")
        for n,pin in expected.items():get(n,pin)
        need(sum(map(len,cache.values()))<=16*1024**2,"bounded original bytes")
        groups={"STAGE_B_PUBLIC.zip":{n:b for n,b in cache.items() if not n.startswith("evidence/private/")},
                "STAGE_B_PRIVATE.zip":{n:b for n,b in cache.items() if n.startswith("evidence/private/")}}
        need([len(groups[k]) for k in groups]==[78,100],"public/private split")
        actual=json.loads(cache["evidence/RESULTS.json"]);ids=json.loads(cache["evidence/CHECKPOINT_IDENTITIES.json"])
        need(actual["status"]=="COMPLETE_ACTUAL_FIXED_POINTS" and actual["selected_ordinals"]==[4,1]
             and actual["accepted_pool_ordinal"]==4 and actual["production_adoption"] is False,"fixed actual selected endpoint")
        checkpoint_rows={}
        for k in ("1","4"):
            name="evidence/private/candidate_"+k.zfill(2)+".json.gz";b=cache[name]
            need(ident(b)==ids[k]["gzip"] and ids[k]==actual["checkpoint_identities"][k],"whole candidate identity")
            checkpoint_rows[name]=b
        checkpoint_rows["evidence/private/ORIGINAL_A.json.gz"]=cache["evidence/private/ORIGINAL_A.json.gz"]
        cpzip=pack(checkpoint_rows);cp=write(out,"CHECKPOINTS_FROZEN.zip",cpzip)
        freeze={"status":"EXACT_ACTUAL_ENDPOINTS_FROZEN","created_unix_ns":time.time_ns(),"selected_ordinal":4,
          "observed_status":actual["status"],"both_original_candidates":[1,4],"candidates":ids,
          "parent_gzip":ident(checkpoint_rows["evidence/private/ORIGINAL_A.json.gz"]),
          "original_RESULT":c["results"],"original_COMPLETE":c["complete"],"original_OWNER":c["owner"],
          "candidate_archive":{"path":str(out/"CHECKPOINTS_FROZEN.zip"),**cp,"member_count":3},
          "new_validation_performed_by_this_program":0,"production_adoption":False,
          "canonical_and_nonbias_proofs":"inherited producer proof; here only whole gzip byte identity verified",
          "intent":"future fresh validation or matched training must bind these endpoints; no new selection"}
        fp=write(out,"CANDIDATES_FROZEN.json",enc(freeze))
        archives={}
        for name,rows in groups.items():
            b=pack(rows);archives[name]={"path":str(out/name),**write(out,name,b),"member_count":len(rows)}
        ledger={"status":"ALL178_ORIGINAL_BYTES_RETAINED","original_count":len(cache),"original_bytes":sum(map(len,cache.values())),
          "files":{n:{**ident(b),"source_version":versions[n],"private":n.startswith("evidence/private/")} for n,b in sorted(cache.items())},
          "archives":archives,"checkpoint_freeze":fp,"checkpoint_archive":freeze["candidate_archive"],"source_originals_unmodified":True,"array_decode_model_DP_solver_HIA":0}
        lp=write(out,"ARCHIVE_LEDGER.json",enc(ledger))
        result={"status":ledger["status"],"archives":archives,"ledger":lp,"original_count":len(cache),"original_bytes":ledger["original_bytes"],
          "wall_seconds":time.monotonic()-begin,"CPU_seconds":time.process_time()-cpu,"metadata_CPU":1,
          "array_decode_model_DP_solver_HIA":0,"checkpoint_freeze":fp,"checkpoint_archive":freeze["candidate_archive"],"no_retry":True}
        write(out,"RESULTS.json",enc(result));print(json.dumps(result),flush=True)
    except BaseException:
        try:write(out,"FAILURE.json",enc({"error":traceback.format_exc(),"read_count":len(cache),"no_retry":True,"originals_unmodified":True}))
        except BaseException:pass
        raise
    finally:signal.alarm(0)
if __name__=="__main__":main()
