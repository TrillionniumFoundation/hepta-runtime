"""Bounded original-byte IO and create-only evidence for the two fixed stages."""
from pathlib import Path
import gzip,hashlib,io,json,os,stat,time
from limits import OUTPUT_FILE_BYTES,OUTPUT_PHASE_BYTES

MAX_ROLE=16*1024*1024
def need(ok,message):
    if not ok:raise ValueError(message)
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def parse(b):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"duplicate JSON key");d[k]=v
        return d
    def bad(x):raise ValueError("nonfinite JSON constant")
    return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
def stable(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read(path,pin,limit=MAX_ROLE):
    p=Path(path);need(p.is_absolute(),"absolute input path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_size==pin["bytes"]<=limit,"bounded regular exact input")
        with os.fdopen(os.dup(fd),"rb") as f:b=f.read(limit+1)
        need(stable(a)==stable(os.fstat(fd))==stable(p.lstat()),"stable original input")
        need(identity(b)==pin,"whole original byte identity")
        return b
    finally:os.close(fd)
def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def gunzip(b,limit=1024*1024):
    with gzip.GzipFile(fileobj=io.BytesIO(b)) as f:r=f.read(limit+1)
    need(len(r)<=limit,"bounded logical gzip")
    return r
class Roles:
    def __init__(self,paths,pins,cost,check):
        need(set(paths)==set(pins),"exact stage input role set")
        self.paths=paths;self.pins=pins;self.cost=cost;self.check=check;self.seen=set()
    def get(self,k,decode=True):
        self.check();need(k not in self.seen,"one original read per stage role")
        self.cost["original_role_reads_started"]=self.cost.get("original_role_reads_started",0)+1
        self.cost["last_original_role"]=k
        b=read(self.paths[k],self.pins[k]);self.seen.add(k)
        self.cost["original_role_reads_completed"]=len(self.seen)
        self.cost["original_role_bytes"]=self.cost.get("original_role_bytes",0)+len(b)
        self.check();return parse(b) if decode else b
    def finish(self,summary):
        need(self.seen==set(self.pins) and len(self.seen)==summary["roles"]
             and self.cost["original_role_bytes"]==summary["bytes"],"complete original data reads")
class Evidence:
    def __init__(self,path):
        self.path=Path(path);self.path.mkdir(mode=0o700,parents=False,exist_ok=False)
        syncdir(self.path.parent);syncdir(self.path);self.files={};self.total=0
    def raw(self,name,b):
        p=self.path/name;need(not Path(name).is_absolute() and ".." not in Path(name).parts,"owned output path")
        need(len(b)<=OUTPUT_FILE_BYTES and self.total+len(b)<=OUTPUT_PHASE_BYTES,"bounded evidence bytes")
        p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
        syncdir(p.parent);self.files[name]=identity(b);self.total+=len(b);return self.files[name]
    def save(self,name,obj):return self.raw(name,canonical(obj)+b"\n")
    def zipped(self,name,obj):return self.raw(name,gzip.compress(canonical(obj),mtime=0))
    def complete(self,result,status,accept_at,cost):
        rr=self.save("RESULTS.json",result)
        manifest=self.save("MANIFEST.json",{"files":dict(self.files),"stored_bytes":self.total})
        return self.save("COMPLETE.json",{"status":status,"results":rr,"manifest":manifest,
            "scientific_acceptance_elapsed_seconds":accept_at,"counts":cost,
            "COMPLETE_fsync_is_in_finalization_window_not_science_deadline":True})
def source_verify(here,seal_pin):
    b=read(str(here/"SOURCE_SEAL.json"),seal_pin,1024*1024);s=parse(b)
    need(set(x.name for x in here.iterdir())==set(s["files"])|{"SOURCE_SEAL.json"},"complete sealed source directory")
    for n,p in s["files"].items():read(str(here/n),p,1024*1024)
    return identity(b)
def stage_a_link(binding):
    root=Path(binding["directory"])
    c=parse(read(str(root/"COMPLETE.json"),binding["complete"],1024*1024))
    m=parse(read(str(root/"MANIFEST.json"),c["manifest"],1024*1024))
    r=parse(read(str(root/"RESULTS.json"),c["results"],4*1024*1024))
    need(m["files"]["RESULTS.json"]==c["results"] and r["status"]==
         "COMPLETE_PG3_REFERENCE" and c["status"]==r["status"],"complete fixed Stage A owner")
    pool=parse(read(str(root/"private/POOL.json"),m["files"]["private/POOL.json"],1024*1024))
    actions=parse(gunzip(read(str(root/"private/SELECTED_ACTIONS.json.gz"),m["files"]["private/SELECTED_ACTIONS.json.gz"],1024*1024),2*1024*1024))
    cps=parse(read(str(root/"private/TRAINING_CHECKPOINTS.json"),m["files"]["private/TRAINING_CHECKPOINTS.json"],1024*1024))
    return r,pool,actions,cps,{"COMPLETE":binding["complete"],"RESULTS":c["results"],
                  "POOL":m["files"]["private/POOL.json"],"SELECTED_ACTIONS":m["files"]["private/SELECTED_ACTIONS.json.gz"],
                  "TRAINING_CHECKPOINTS":m["files"]["private/TRAINING_CHECKPOINTS.json"]}

def qualification_link(binding,seal):
    p=Path(binding["directory"])
    c=parse(read(str(p/"COMPLETE.json"),binding["complete"],1024*1024))
    r=parse(read(str(p/"RESULTS.json"),c["results"],1024*1024))
    need(c["status"]==r["status"]=="PASS_MATCHED3BIAS_PURE_MATRIX" and r["source_seal"]==seal
         and r["counts"]["checks"]==12 and r["counts"]["toy_value_gradient_calls"]==29
         and r["counts"]["mock_Adam_updates"]==64
         and r["counts"]["actual_Hepta_array_decodes"]==0,"same-source actual fixed qualification")
    owner=parse(read(binding["owner_result_path"],binding["owner_result"],1024*1024))
    need(owner["stage"]=="QUALIFY" and owner["status"]=="CHILD_SUCCEEDED" and
         owner["exit_code"]==0 and owner["reaped"] is True and
         owner["child_evidence_directory"]==binding["directory"],
         "observed successful same qualification owner")
    return {"COMPLETE":binding["complete"],"RESULTS":c["results"],"OWNER_RESULT":binding["owner_result"]}
