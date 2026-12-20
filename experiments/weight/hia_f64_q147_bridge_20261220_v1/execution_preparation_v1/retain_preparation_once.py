"""Source-only custody preparation, without scientific imports or executions."""
from pathlib import Path
import datetime, hashlib, json, os, stat, zipfile
ROOT=Path("/workspace/scratch/601614ff46a5/research_resume21/hia_common/f64_bridge_execution_preparation_v1")
SOURCE_PREP=ROOT.parent/"f64_bridge_preparation_v1"
TEMP=Path("/tmp/wsp601614-f64-bridge-functional-prep-custody-20261220-v1")
NAME="HeptaRuntime_Q147_F64_Functional_Gate_Execution_Preparation_20261220_v1.private.zip"
def sha(x): return hashlib.sha256(x).hexdigest()
def read(path):
    assert path.resolve()==path and not path.is_symlink()
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        assert stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=32<<20
        parts=[]
        while True:
            x=os.read(fd,65536)
            if not x: break
            parts.append(x)
        b=os.fstat(fd)
        assert all(getattr(a,k)==getattr(b,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_nlink"))
        raw=b"".join(parts); assert len(raw)==a.st_size
        return raw
    finally: os.close(fd)
def jb(x): return (json.dumps(x,indent=2,ensure_ascii=False)+"\n").encode()
def write(path,raw):
    with path.open("xb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
def main():
    assert not TEMP.exists()
    pr=read(ROOT/"PROTOCOL_FROZEN.json")
    assert sha(pr)=="87eea5862326dfe7b9bc543490e3d8f311f396d136df55e3ce355877c3189b18"
    p=json.loads(pr)
    assert not Path(p["execution_root"]).exists() and not Path(p["durable_claim_root"]).exists()
    files={}; paths={}
    def add(path,name,pin=None):
        assert name not in files and not name.startswith("/") and ".." not in Path(name).parts
        raw=read(path)
        if pin: assert (len(raw),sha(raw))==(pin["bytes"],pin["sha256"])
        files[name]=raw; paths[name]=path
    for x in p["source_files"]: add(Path(p["source_root"])/x["path"],"source/"+x["path"],x)
    for x in p["compiler_files"]: add(Path(p["compiler_root"])/x["path"],"compiler/"+x["path"],x)
    for path in sorted(ROOT.iterdir()):
        if path.is_file():
            assert path.suffix in (".json",".md",".py",".diff")
            add(path,"execution_preparation/"+path.name)
    for name in ("SOURCE_ONLY_PROTOCOL.json","ABI_ZH.md","METHOD_ZH.md","LIBRARY_RETENTION.json","PREPARATION_ARCHIVE_RECEIPT.json","SOURCE_EMISSION_RECEIPT.json","FINAL_SOURCE_STATIC_REVIEW.json"):
        add(SOURCE_PREP/name,"source_preparation/"+name)
    for x in p["driver_files"]:
        raw=files["execution_preparation/"+x["path"]]
        assert (len(raw),sha(raw))==(x["bytes"],x["sha256"])
    rr=files["execution_preparation/REQUEST_FROZEN.json"]
    assert sha(rr)=="482f6531930fb08312fd1be34f9e5a25687f9eb9a26e032c82932cfe4db49f14"
    rows=[{"path":n,"bytes":len(r),"sha256":sha(r)} for n,r in sorted(files.items())]
    manifest={"schema":"hepta.F64-functional-gate.execution-preparation-custody.v1","protocol_sha256":sha(pr),"request_sha256":sha(rr),"files":rows,"file_count":len(rows),"uncompressed_payload_bytes":sum(x["bytes"] for x in rows),"scope":"source and preparation only; no new build, fixture, reference or native execution","compiler_files_unchanged":52,"source_files_unchanged":14,"actual_new_build_reference_native_calls":0,"generated_utc":datetime.datetime.now(datetime.timezone.utc).isoformat()}
    mr=jb(manifest)
    assert not (ROOT/"PREPARATION_ARCHIVE_MANIFEST.json").exists() and not (ROOT/"PREPARATION_ARCHIVE_RECEIPT.json").exists()
    TEMP.mkdir(mode=0o700); target=TEMP/NAME
    with zipfile.ZipFile(target,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for n,r in sorted(files.items()): z.writestr(n,r)
        z.writestr("MANIFEST.json",mr)
    with zipfile.ZipFile(target) as z:
        assert len(z.namelist())==len(files)+1 and len(set(z.namelist()))==len(z.namelist())
        assert z.read("MANIFEST.json")==mr
        for x in rows:
            r=z.read(x["path"]); assert (len(r),sha(r))==(x["bytes"],x["sha256"])
    for n,path in paths.items(): assert read(path)==files[n]
    raw=read(target)
    receipt={"status":"ARCHIVE_COMPLETE_FULL_BYTE_READBACK_PASSED","path":str(target),"filename":NAME,"bytes":len(raw),"sha256":sha(raw),"manifest_sha256":sha(mr),"manifest_files":len(rows),"archive_members":len(files)+1,"all_manifest_files_verified":True,"all_originals_unchanged":True,"protocol_sha256":sha(pr),"request_sha256":sha(rr),"actual_new_build_reference_native_calls":0}
    write(ROOT/"PREPARATION_ARCHIVE_MANIFEST.json",mr)
    write(ROOT/"PREPARATION_ARCHIVE_RECEIPT.json",jb(receipt))
    print(json.dumps(receipt))
if __name__=="__main__": main()

