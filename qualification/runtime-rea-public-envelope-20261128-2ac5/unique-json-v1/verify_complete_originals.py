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
 graph=json.loads((p/"qualification.json").read_bytes())["complete_original_graph"]
 start=time.monotonic();seen=set();members=0;nested_count=0;nested_bytes=0
 with tempfile.TemporaryDirectory(prefix="hia-complete-originals-")as tmp:
  arc=Path(tmp)/"originals.tar.gz";nested=Path(tmp)/"original-fullgraph.tar.gz";whole=hashlib.sha256();count=0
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
    dest=nested.open("xb")if key==graph["archive_pin"]["sha256"]else None
    while True:
     b=f.read(1048576)
     if not b:break
     h.update(b);size+=len(b)
     if dest is not None:dest.write(b)
    if dest is not None:dest.close()
    assert h.hexdigest()==key and size==expected[key];seen.add(key)
  assert nested.exists()and nested.stat().st_size==graph["archive_pin"]["bytes"]
  assert digest(nested)==graph["archive_pin"]["sha256"]
  nested_seen=set()
  with tarfile.open(nested,"r|gz")as tar:
   it=iter(tar);item=next(it)
   assert item.isfile()and item.name=="complete-manifest.json"and item.mode==0o400
   raw=tar.extractfile(item).read()
   assert len(raw)==graph["manifest_bytes"]and hashlib.sha256(raw).hexdigest()==graph["manifest_sha256"]
   full=json.loads(raw);assert full["schema"]=="hepta.complete-fullgraph-cas.v1"
   assert len(full["entries"])==graph["entries"]and len(full["objects"])==graph["objects"]
   files=directories=links=logical=0
   for name,row in full["entries"].items():
    rel=Path(name);assert not rel.is_absolute()and all(x not in("..",".","")for x in rel.parts)
    assert len(row["identity"])==9 and isinstance(row["mode"],int)
    if row["kind"]=="file":
     assert full["objects"][row["sha256"]]==row["bytes"];files+=1;logical+=row["bytes"]
    elif row["kind"]=="directory":directories+=1
    else:
     assert row["kind"]=="symlink"and hashlib.sha256(bytes.fromhex(row["target_hex"])).hexdigest()==row["target_sha256"];links+=1
   assert (files,directories,links,logical)==(graph["files"],graph["directories"],graph["symlinks"],graph["logical_bytes"])
   assert full["required_complete_objects"]==graph["required_complete_objects"]
   for key in full["required_complete_objects"].values():assert key in full["objects"]
   for item in it:
    assert item.isfile()and item.mode==0o400 and item.name.startswith("objects/")
    key=item.name[8:];assert key in full["objects"]and key not in nested_seen and item.size==full["objects"][key]
    h=hashlib.sha256();size=0
    with tar.extractfile(item)as f:
     while True:
      b=f.read(1048576)
      if not b:break
      h.update(b);size+=len(b)
    assert size==item.size and h.hexdigest()==key
    nested_seen.add(key);nested_count+=1;nested_bytes+=size
   assert nested_seen==set(full["objects"])and nested_count==graph["objects"]and nested_bytes==graph["unique_bytes"]
 assert seen==set(expected)and len(seen)==m["unique_objects"]and members==len(seen)+1
 assert len(index["entries"])==m["source_files"]and sum(r["bytes"]for r in index["entries"])==m["complete_source_bytes"]
 assert sum(expected.values())==m["unique_bytes"]
 print(json.dumps({"state":"PASS","files":len(index["entries"]),"full_source_bytes":m["complete_source_bytes"],"objects":len(seen),"all_complete_object_bytes_verified":True,"nested_original_files":graph["files"],"nested_original_objects":nested_count,"nested_unique_bytes":nested_bytes,"all_nested_original_object_bytes_verified":True,"archive_sha256":m["archive_sha256"],"elapsed":time.monotonic()-start}),flush=True)
if __name__=="__main__":main()
