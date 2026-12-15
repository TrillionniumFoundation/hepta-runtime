import hashlib,json,os,pathlib,resource,signal,shutil
resource.setrlimit(resource.RLIMIT_CPU,(20,20))
resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
signal.signal(signal.SIGALRM,signal.SIG_DFL)
signal.setitimer(signal.ITIMER_REAL,45)
os.umask(0o077)
packet=pathlib.Path("/home/qian-qi/wsp32_rog_stage_packet_20261215_5177_v2.json")
b=packet.read_bytes()
assert len(b)==171502 and hashlib.sha256(b).hexdigest()=="7b870c3e07774d5a2e9f2d9bfd0bcfdb7aab6cccbbd8994a3ce08dde1268f894"
p=json.loads(b);assert p["schema"]=="wsp32-rog-source-stage-v2"
root=pathlib.Path(p["destination_root"]);assert str(root)=="/home/qian-qi/wsp_fit53_additional_frozen32_rog_20261215_5177_v2"
assert shutil.disk_usage(root.parent).free>=268435456
root.mkdir(exist_ok=False);(root/"source_v2").mkdir();(root/"research").mkdir()
records=[]
def write(rel,data,expected):
 rel=pathlib.PurePosixPath(rel);assert not rel.is_absolute() and ".." not in rel.parts
 assert len(data)<=2097152 and hashlib.sha256(data).hexdigest()==expected
 dest=root/rel;dest.parent.mkdir(parents=True,exist_ok=True)
 with dest.open("xb") as f:f.write(data);f.flush();os.fsync(f.fileno())
 assert hashlib.sha256(dest.read_bytes()).hexdigest()==expected
 records.append(dict(path=str(rel),bytes=len(data),sha256=expected))
for f in p["files"]:
 data=f["content"].encode();assert len(data)==f["bytes"];write("source_v2/"+f["path"],data,f["sha256"])
original=pathlib.Path(p["original_research_root"])
for prefix,key in (("","research_files"),("fit53_historical/value_edit/","historical_files")):
 for name,expected in p["research_files"][key].items():
  path=original/(prefix+name);assert not path.is_symlink();write("research/"+prefix+name,path.read_bytes(),expected)
f=p["prior32"];data=f["content"].encode();assert len(data)==f["bytes"];write("research/prior_fresh32.json",data,f["sha256"])
f=p["private_heads"];path=pathlib.Path(f["source"]);assert not path.is_symlink();data=path.read_bytes();assert len(data)==f["bytes"];write("private_heads.json",data,f["sha256"])
receipt=dict(schema="original-new32-ROG-stage-receipt-v2",status="STAGED_SCIENCE_NOT_EXECUTED",packet_sha256=hashlib.sha256(b).hexdigest(),files=records,source_files=16,research_files=33,private_head_files=1,new_schedule_calls=0,model_solver_forward_NPZ_graph_decodes=0)
rb=(json.dumps(receipt,sort_keys=True,indent=2)+"\n").encode()
with (root/"STAGE_RECEIPT.json").open("xb") as f:f.write(rb);f.flush();os.fsync(f.fileno())
print(json.dumps(dict(status=receipt["status"],receipt_bytes=len(rb),receipt_sha256=hashlib.sha256(rb).hexdigest(),source_files=16,research_files=33,private_head_files=1,new_schedule_calls=0,science_calls=0)),flush=True)
