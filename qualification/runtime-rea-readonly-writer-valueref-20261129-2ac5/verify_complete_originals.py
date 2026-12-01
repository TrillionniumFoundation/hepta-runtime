"""Verify all complete originals from bounded Git-safe CAS archive parts."""
from pathlib import Path
import hashlib,json,sys,tarfile,tempfile,time
def digest(p):
 h=hashlib.sha256()
 with p.open("rb")as f:
  while True:
   b=f.read(1048576)
   if not b:break
   h.update(b)
 return h.hexdigest()
def main():
 p=Path(sys.argv[1]).resolve()if len(sys.argv)>1 else Path(__file__).resolve().parent
 m=json.loads((p/"custody-terminal.json").read_bytes());index_raw=(p/"index.json").read_bytes()
 assert m["state"]=="PASS"and hashlib.sha256(index_raw).hexdigest()==m["index_sha256"]
 index=json.loads(index_raw);expected={r["sha256"]:r["bytes"]for r in index["entries"]}
 start=time.monotonic();seen=set();members=0
 with tempfile.TemporaryDirectory(prefix="hia-complete-originals-")as tmp:
  arc=Path(tmp)/"originals.tar.gz";whole=hashlib.sha256();count=0
  with arc.open("xb")as out:
   for part in m["parts"]:
    name=Path(part["path"]);assert not name.is_absolute()and ".."not in name.parts
    data=(p/"parts"/name).read_bytes()
    assert len(data)==part["bytes"]and hashlib.sha256(data).hexdigest()==part["sha256"]
    out.write(data);whole.update(data);count+=len(data)
  assert count==m["archive_bytes"]and whole.hexdigest()==m["archive_sha256"]
  with tarfile.open(arc,"r|gz")as tar:
   for item in tar:
    members+=1;assert item.isfile()
    f=tar.extractfile(item);assert f is not None
    if members==1:
     assert item.name=="index.json"and f.read()==index_raw;continue
    assert item.name.startswith("objects/")
    key=item.name[8:];assert key in expected and key not in seen and item.size==expected[key]
    h=hashlib.sha256();size=0
    while True:
     b=f.read(1048576)
     if not b:break
     h.update(b);size+=len(b)
    assert h.hexdigest()==key and size==expected[key];seen.add(key)
 assert seen==set(expected)and len(seen)==m["unique_objects"]and members==len(seen)+1
 assert len(index["entries"])==m["source_files"]and sum(r["bytes"]for r in index["entries"])==m["complete_source_bytes"]
 assert sum(expected.values())==m["unique_bytes"]
 print(json.dumps({"state":"PASS","files":len(index["entries"]),"full_source_bytes":m["complete_source_bytes"],"objects":len(seen),"all_complete_object_bytes_verified":True,"archive_sha256":m["archive_sha256"],"elapsed":time.monotonic()-start}),flush=True)
if __name__=="__main__":main()
