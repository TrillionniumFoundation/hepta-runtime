import hashlib,json,os,runpy,stat,sys
from pathlib import Path
root=Path("/home/qq/wsp22_p1_full_ci_ef7f2d66edc9_v2/controls")
def need(x,s):
 if not x:raise RuntimeError(s)
def unique(rows):
 d={}
 for k,v in rows:need(k not in d,"duplicate control key");d[k]=v
 return d
need(len(sys.argv)==3,"sealed source and actual isolated tools receipt")
raw=(root/"SEAL.json").read_bytes();need(hashlib.sha256(raw).hexdigest()==sys.argv[1],"root expected control seal")
seal=json.loads(raw,object_pairs_hook=unique);need(seal["schema"]=="wsp-source-full-CI-controls.v2","source schema")
for name,pin in seal["files"].items():
 path=root/name;need(not Path(name).is_absolute() and ".." not in Path(name).parts and path.resolve(strict=True)==path,"bounded real source path")
 m=path.lstat();need(stat.S_ISREG(m.st_mode) and m.st_uid==os.geteuid() and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o600 and m.st_size==pin["bytes"]<=65536,"private source metadata")
 body=path.read_bytes();need(len(body)==pin["bytes"] and hashlib.sha256(body).hexdigest()==pin["sha256"],"complete original source pin")
sys.path.insert(0,str(root));sys.argv[0]=str(root/"run_full_ci.py")
runpy.run_path(sys.argv[0],run_name="__main__")
