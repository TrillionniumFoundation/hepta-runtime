import ast,hashlib,json,os,pathlib,stat,sys,time
P=pathlib.Path("/tmp/wsp_observable_v2_stage_packet_5177.json")
raw=P.read_bytes()
assert hashlib.sha256(raw).hexdigest()=="e64832bab509789184ba9d7a71136b9910750020602602fb232f9695cb4854fe"
d=json.loads(raw);root=pathlib.Path(d["root"]);root.mkdir(mode=0o700,exist_ok=False)
src=root/"source_v2";src.mkdir(mode=0o700,exist_ok=False)
def save(p,b):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    assert p.read_bytes()==b
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
ids={};asts=0
for n,t in d["source_files"].items():
    assert pathlib.Path(n).name==n
    b=t.encode()
    if n.endswith(".py"):ast.parse(t,filename=n);asts+=1
    ids[n]=save(src/n,b)
assert asts==6
seal=json.loads(d["source_files"]["SOURCE_SEAL.json"])
assert {n:v for n,v in ids.items() if n!="SOURCE_SEAL.json"}==seal["files"]
bid=save(root/"BINDING.json",d["binding_text"].encode())
reqid=save(root/"REQUEST.json",(json.dumps(d["request"],indent=2)+"\n").encode())
b=json.loads(d["binding_text"]);exe=pathlib.Path(b["python_executable"])
assert exe.resolve()==pathlib.Path(sys.executable).resolve()
with exe.open("rb") as f:exeh=hashlib.file_digest(f,"sha256").hexdigest()
assert exeh==b["python_executable_sha256"]
assert b["cpu_id"] in os.sched_getaffinity(0)
assert pathlib.Path(b["private_zip"]).stat().st_size==26181794
sel=json.loads(d["source_files"]["INPUT_SELECTION.json"])
public=pathlib.Path(b["public_root"])
stat_count=0
for n,r in sel["files"].items():
    if n.startswith("private/"):continue
    st=(public/n).lstat();assert stat.S_ISREG(st.st_mode) and st.st_size==r["bytes"];stat_count+=1
assert stat_count==38
for q in (src,root):
    fd=os.open(q,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
receipt={"schema":"retained-observable-local-stage-v2","status":"PASS_SOURCE_AST_AND_METADATA_ONLY","source_files":ids,"six_AST_parses":asts,"scientific_module_imports":0,"data_JSON_decodes":0,"public_original_stat_checks":stat_count,"private_original_stat_size":26181794,"binding":bid,"request":reqid,"executable_sha256":exeh,"cpu_available":b["cpu_id"],"actual_scientific_dispatches":0}
text=json.dumps(receipt,sort_keys=True,indent=2)+"\n"
save(root/"STAGE_RECEIPT.json",text.encode());print(text)
