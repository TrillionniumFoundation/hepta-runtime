"""Only bounded IO, resource observations and same-owner request binding."""
import hashlib,json,os,resource,stat,time
from pathlib import Path,PurePosixPath
from capture_io import need,parse,canonical,record,read_exact,source_seal
MAX_OUTPUT=4*1024*1024
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def write_new(path,raw):
    path=Path(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(os.dup(fd),"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
    syncdir(path.parent)
    return record(raw)
def save_new(path,obj):
    return write_new(path,(canonical(obj)+"\n").encode())
def process_identity(pid=None):
    pid=os.getpid() if pid is None else pid
    base=Path("/proc")/str(pid)
    raw=(base/"stat").read_text();tail=raw[raw.rfind(")")+2:].split()
    need(len(tail)>=20,"complete proc stat")
    return {"pid":pid,"ppid":int(tail[1]),"start_ticks":int(tail[19]),
            "boot_id":Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "namespaces":{k:os.readlink(base/"ns"/k) for k in ("pid","mnt","user")}}
def cgroup_observation():
    """Own cgroup observation, never a claim of individual OOM attribution."""
    try:
        raw=Path("/proc/self/cgroup").read_text()
        need(len(raw)<=16384,"bounded own cgroup")
        rows=[x[3:] for x in raw.splitlines() if x.startswith("0::")]
        result={"self_cgroup":raw,"scope":"possibly shared; not individual attribution"}
        if len(rows)==1:
            p=PurePosixPath(rows[0]);need(p.is_absolute() and ".." not in p.parts,"own cgroup path")
            base=Path("/sys/fs/cgroup").joinpath(*p.parts[1:])
            for name in ("memory.events","memory.events.local","memory.max","memory.current"):
                try:
                    s=(base/name).read_text();need(len(s)<=16384,"bounded cgroup observation")
                    result[name]=s
                except (OSError,ValueError) as exc:result[name]={"unavailable":type(exc).__name__}
        return result
    except (OSError,ValueError) as exc:return {"unavailable":type(exc).__name__}
class Evidence:
    def __init__(self,root):
        self.root=Path(root);self.root.mkdir(mode=0o700,exist_ok=False);syncdir(self.root.parent)
        (self.root/"private").mkdir(mode=0o700);syncdir(self.root)
        self.files={};self.total=0;self.stage_no=0
    def save(self,name,obj):
        p=PurePosixPath(name)
        need(not p.is_absolute() and ".." not in p.parts and str(p)==name,"safe evidence name")
        raw=(canonical(obj)+"\n").encode()
        need(name not in self.files and self.total+len(raw)<=MAX_OUTPUT,"bounded evidence")
        pin=write_new(self.root/name,raw);self.files[name]=pin;self.total+=len(raw);return pin
    def stage(self,name,counts,wall,cpu):
        r=resource.getrusage(resource.RUSAGE_SELF)
        entry={"stage":name,"process":process_identity(),"ru_maxrss_KiB":int(r.ru_maxrss),
               "ru_maxrss_scope":"this Linux child process, cumulative high-water mark",
               "wall_seconds":time.monotonic()-wall,"CPU_seconds":time.process_time()-cpu,
               "counts":dict(counts)}
        try:
            s=Path("/proc/self/status").read_text()
            entry["proc_memory"]={line.split(":",1)[0]:line.split(":",1)[1].strip()
                for line in s.splitlines() if line.startswith(("VmRSS:","VmHWM:","VmSize:"))}
        except OSError as exc:entry["proc_memory_unavailable"]=type(exc).__name__
        self.save(f"STAGE_{self.stage_no:02d}_{name}.json",entry);self.stage_no+=1
        return entry
def load_request(path,digest,here):
    raw=Path(path).read_bytes()
    need(len(raw)<=32768 and record(raw)["sha256"]==digest,"actual request full SHA")
    r=parse(raw);plan=parse((here/"PLAN.json").read_bytes())
    need(set(r)=={"schema","request_id","status","source_seal_sha256","paths","limits","root_approval_commit"},
         "exact actual request schema")
    need(r["schema"]=="reduced46-once-request-v1" and r["request_id"]==plan["request_id"]
         and r["limits"]==plan["limits"],"frozen request role/budget")
    need(r["status"]=="ROOT_APPROVED_SINGLE_ATTEMPT","root execution approval")
    commit=r["root_approval_commit"]
    need(isinstance(commit,str) and len(commit)==40 and all(c in "0123456789abcdef" for c in commit),
         "immutable approval commit")
    need(set(r["paths"])=={"source","output","audited46_export","parent_gzip"},"exact configured paths")
    for value in r["paths"].values():need(isinstance(value,str) and Path(value).is_absolute(),"absolute configured path")
    need(Path(r["paths"]["source"]).resolve()==here,"actual source path binding")
    sealed=source_seal(here,r["source_seal_sha256"])
    return r,record(raw),sealed
