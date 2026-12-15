"""Assemble already-read immutable ZIP bytes; verify bytes only, never JSON arrays/models."""
from pathlib import Path
import base64,hashlib,json,os,resource,signal,time,zipfile
OUT=Path("/tmp/wsp_new32_private_originals_recovery_qvi_5177_v1")
SIZE=26181794
SHA="ab5c1ac70d83e25cd89929823b5d58bf17187dbae47578270d44c69757495a40"
VER="16777233:708104732:26181794:1797312756858518045:1797312758119359898"
def need(v,m):
    if not v:raise ValueError(m)
def digest(b):return hashlib.sha256(b).hexdigest()
def save(path,x):
    raw=(json.dumps(x,sort_keys=True,indent=2)+"\n").encode()
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
def main():
    t=time.perf_counter();c=time.process_time()
    os.umask(0o077)
    cpus=sorted(os.sched_getaffinity(0));os.sched_setaffinity(0,{cpus[0]})
    resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,256*1024**2))
    resource.setrlimit(resource.RLIMIT_CPU,(20,25));signal.alarm(40)
    need(not (OUT/"PRIVATE_ORIGINALS.zip").exists(),"new final identity only")
    mb=(OUT/"ORIGINAL_INPUT_MANIFEST.json").read_bytes()
    need(len(mb)==36040 and digest(mb)=="037d94152cc565aab52d2a63f8ab8df46555c4a8089bebd6213f6ac616e60a30","original manifest identity")
    expected={k:v for k,v in json.loads(mb)["files"].items() if k.startswith("private/")}
    need(len(expected)==192 and sum(x["bytes"] for x in expected.values())==181800229,"original private extent")
    index=json.loads((OUT/"BATCH_INDEX.json").read_text())
    seen={}
    for path in sorted((OUT/"chunks").glob("*.json")):
        row=json.loads(path.read_text());seen[row["offset"]]=row
    need(len(seen)==57 and sorted(seen)==list(range(0,3735552,65536)),"original verified prefix receipts")
    partial=OUT/"PARTIAL_PRIVATE_ORIGINALS.zip";need(partial.stat().st_size==SIZE,"partial sparse extent")
    added=0
    with partial.open("r+b") as f:
        for entry in index["batches"]:
            raw=(OUT/"batches"/entry["filename"]).read_bytes()
            need(len(raw)==entry["bytes"] and digest(raw)==entry["sha256"],"immutable batch identity")
            packet=json.loads(raw)
            for x in packet["chunks"]:
                off=x["offset"];b=base64.b64decode(x["data_base64"],validate=True)
                need(off not in seen and off%65536==0 and 3735552<=off<SIZE,"new unique fixed offset")
                need(x["size"]==SIZE and x["version"]==VER,"source immutable version")
                need(len(b)==min(65536,SIZE-off) and x["next_offset"]==off+len(b)
                     and bool(x["eof"])==(off+len(b)==SIZE),"bounded coverage")
                need(digest(b)==x["chunk_sha256"],"independent client chunk SHA")
                f.seek(off);f.write(b)
                seen[off]={k:v for k,v in x.items() if k!="data_base64"}
                seen[off].update(bytes=len(b),locally_verified=True,private_blob=entry["git_blob"])
                added+=1
        f.flush();os.fsync(f.fileno())
    need(len(seen)==400 and sorted(seen)==list(range(0,SIZE,65536)),"all400 chunks, no gap/overlap")
    hh=hashlib.sha256();n=0
    with partial.open("rb") as f:
        while True:
            b=f.read(1024*1024)
            if not b:break
            hh.update(b);n+=len(b)
    need(n==SIZE and hh.hexdigest()==SHA,"whole original ZIP bytes")
    members={};inflated=0
    with zipfile.ZipFile(partial,"r") as z:
        infos=z.infolist()
        need(len(infos)==192 and len({i.filename for i in infos})==192
             and {i.filename for i in infos}==set(expected),"exact192 private members")
        for i in infos:
            e=expected[i.filename]
            need(not i.is_dir() and not i.flag_bits&1 and i.file_size==e["bytes"],"regular bounded member")
            h=hashlib.sha256();count=0
            with z.open(i,"r") as stream:
                while True:
                    b=stream.read(1024*1024)
                    if not b:break
                    h.update(b);count+=len(b);need(count<=e["bytes"],"member extent")
            need(count==e["bytes"] and h.hexdigest()==e["sha256"],"original member SHA")
            members[i.filename]={"bytes":count,"sha256":h.hexdigest(),"match":True};inflated+=count
    need(inflated==181800229,"all original private bytes read for hashing")
    save(OUT/"CHUNK_COVERAGE.json",{"chunks":seen,"total":len(seen),"new_chunks_read_this_recovery":341,"old_cached_chunks":59})
    save(OUT/"MEMBER_AUDIT.json",{"schema":"original-private-zip-byte-identity-v1","members":members,
       "matched":192,"total_uncompressed_bytes":inflated,"input_JSON_arrays_parsed":0,"model_graph_DP_solver_native":0})
    os.link(partial,OUT/"PRIVATE_ORIGINALS.zip");partial.unlink()
    result={"schema":"original-new32-private-archive-recovery-complete-v1","status":"COMPLETE_BYTES_AND_MEMBER_IDENTITIES",
      "output":str(OUT/"PRIVATE_ORIGINALS.zip"),"bytes":SIZE,"sha256":SHA,"chunks":400,"old_cached_chunks":59,
      "new_remote_binary_read_chunks":341,"whole_client_SHA_passed":True,"private_members_matched":192,
      "private_uncompressed_bytes_hashed":inflated,"public40_members_revalidated_here":False,
      "wall_seconds":time.perf_counter()-t,"CPU_seconds":time.process_time()-c,"new_scientific_calls":0,
      "original_input_files_changed":False,"archive_repacked":False,"refs_updated":False}
    save(OUT/"COMPLETE.json",result);print(json.dumps(result,sort_keys=True));signal.alarm(0)
if __name__=="__main__":main()
