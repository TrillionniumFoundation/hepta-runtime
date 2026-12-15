from pathlib import Path
import hashlib,json,os,sys
ROOT=Path("/home/qian-qi/wsp_history_exposure_catalog_20261215_5177_v1")
CARRIER=Path("/home/qian-qi/wsp_history_exposure_catalog_20261215_5177_v1.carrier.json")
EXPECTED={"bytes":306850,"sha256":"23db01fdc0b43adcfe673b846c681d3adc8e2963f417efd5e3d168586514eb27"}
def need(x,m):
 if not x: raise ValueError(m)
need(CARRIER.is_file() and not CARRIER.is_symlink() and CARRIER.stat().st_size==EXPECTED["bytes"],"carrier regular bounded file")
with CARRIER.open("rb") as f:b=f.read(EXPECTED["bytes"]+1)
need(len(b)==EXPECTED["bytes"] and hashlib.sha256(b).hexdigest()==EXPECTED["sha256"],"carrier byte identity")
c=json.loads(b)
need(c["schema"]=="history-catalogue-byte-stage-carrier-v1" and c["root"]==str(ROOT),"stage fixed namespace")
need(not ROOT.exists(),"create-only namespace already exists; no reentry")
ROOT.mkdir(mode=0o700)
seen=set()
for row in c["files"]:
 name=row["path"]; p=Path(name)
 need(not p.is_absolute() and ".." not in p.parts and len(p.parts)==2 and p.parts[0] in ("source_v1","control") and name not in seen,"stage path")
 seen.add(name); data=row["content"].encode("utf-8")
 need(len(data)==row["bytes"] and hashlib.sha256(data).hexdigest()==row["sha256"],"stage entry identity")
 target=ROOT/name; target.parent.mkdir(exist_ok=True)
 with target.open("xb") as f:f.write(data);f.flush();os.fsync(f.fileno())
 need(target.read_bytes()==data,"stage readback")
receipt=dict(schema="history-catalogue-source-stage-receipt-v1",carrier=EXPECTED,files=[{k:r[k] for k in ("path","bytes","sha256")} for r in c["files"]],original_data_reads=0,scientific_calls=0)
with (ROOT/"FILES_STAGED.json").open("x") as f:json.dump(receipt,f,sort_keys=True);f.write("\n");f.flush();os.fsync(f.fileno())
sys.path.insert(0,str(ROOT/"source_v1"))
sys.argv=["owner","--request",str(ROOT/"control/REQUEST.json"),"--bytes","1703","--sha256","6eb52694ed90f0267010b3c8f9cf51629a5da4b1f3b8360e8301d55570bac935"]
from owner import main
main()
