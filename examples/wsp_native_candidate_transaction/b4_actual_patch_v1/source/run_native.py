"""Two actual WSP18 calls on a frozen successful development checkpoint.
No forward, DP, fitting, compile, production writes or controller adoption.
"""
from pathlib import Path
import hashlib,json,os,platform,resource,signal,struct,sys,time

def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def need(v,m):
    if not v:raise ValueError(m)
def read(pin,cap=32*1024*1024):
    p=Path(pin["path"]);need(p.is_absolute() and not p.is_symlink(),"regular absolute input")
    with p.open("rb") as f:b=f.read(cap+1)
    need(len(b)<=cap and ident(b)=={k:pin[k] for k in ("bytes","sha256")},"pinned bytes changed: "+p.name)
    return b
def put(root,name,b):
    p=root/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    return ident(b)
def js(v):return (json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def main(path,expected):
    start=time.monotonic();cpu=time.process_time()
    resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,256*1024**2))
    resource.setrlimit(resource.RLIMIT_CPU,(10,10));signal.alarm(15)
    raw=Path(path).read_bytes();need(ident(raw)==expected,"config binding")
    c=json.loads(raw);need(c["schema"]=="b4-native-patch-two-call-v1","schema")
    root=Path(c["output"]);root.mkdir(mode=0o700,parents=False,exist_ok=False)
    put(root,"STARTED.json",js({"maximum_native_calls":2,"config":ident(raw),"pid":os.getpid(),"production_adoption":False}))
    source=Path(__file__).resolve().parent
    for name,pin in c["sources"].items():read({"path":str(source/name),**pin},65536)
    read(c["python"]);need(Path(sys.executable).resolve()==Path(c["python"]["path"]).resolve(),"Python identity")
    need(platform.system()=="Linux" and platform.machine()=="x86_64" and sys.byteorder=="little","ABI platform")
    need(struct.calcsize("P")==8 and struct.calcsize("L")==8,"ABI word size")
    assets={k:read(v,65536) for k,v in c["native"].items()}
    need(assets["image"][:6]==b"\x7fELF\x02\x01" and int.from_bytes(assets["image"][18:20],"little")==62,"ELF64 x86")
    accepted=json.loads(read(c["accepted_result"],1024*1024))
    complete=json.loads(read(c["accepted_complete"],65536))
    need(accepted["accepted_pool_ordinal"]==4 and accepted["status"]=="COMPLETE_ACTUAL_FIXED_POINTS","frozen actual candidate")
    need(complete["results"]=={k:c["accepted_result"][k] for k in ("bytes","sha256")},"COMPLETE binds actual result")
    from fit53_adapter import Snapshot,plan,materialize_retained,restored_parent
    from patch_backend import Wsp18PatchBackend
    parent=Snapshot.read(read(c["parent"],4*1024**2),"gzip")
    target=Snapshot.read(read(c["candidate"],4*1024**2),"gzip")
    need(ident(parent.canonical)==c["parent_canonical"] and ident(target.canonical)==c["candidate_canonical"],"complete canonical identity")
    need(ident(parent.payload)==c["parent_payload"],"physical parent head identity")
    edit=plan(parent,target,(97,))
    old=struct.unpack("<196Q",parent.payload);new=struct.unpack("<196Q",target.payload)
    changed=[i for i,(a,b) in enumerate(zip(old,new,strict=True)) if a!=b]
    need(changed==[97] and old[97]==int(c["old_word"],16) and new[97]==int(c["new_word"],16),"one exact READ bias word")
    need(edit.forward==struct.pack("<QQQ",97,old[97],new[97]) and edit.inverse==struct.pack("<QQQ",97,new[97],old[97]),"exact 24-byte patch and inverse")
    for name,b in [("private/PARENT_HEAD.bin",parent.payload),("private/TARGET_HEAD.bin",target.payload),("private/FORWARD_PATCH.bin",edit.forward),("private/INVERSE_PATCH.bin",edit.inverse),("PLAN.json",edit.document),("SUPPORT.json",edit.support_document)]:put(root,name,b)
    backend=Wsp18PatchBackend(Path(c["native"]["image"]["path"]).parent,c["native"]["receipt"]["sha256"])
    put(root,"CALL1_INTENT.json",js({"ordinal":1,"op":"forward","input":ident(parent.payload),"patch":ident(edit.forward)}))
    out=backend.apply(parent.payload,edit.forward)
    put(root,"CALL1_TRANSCRIPT.json",js(backend.transcripts[-1]))
    put(root,"private/ACTUAL_EDITED_HEAD.bin",out)
    selected=materialize_retained(parent,edit,out)
    put(root,"private/ACTUAL_CANDIDATE.json.gz",selected.artifact)
    need((root/"private/ACTUAL_CANDIDATE.json.gz").read_bytes()==target.artifact,"exact retained candidate artifact readback")
    put(root,"CALL2_INTENT.json",js({"ordinal":2,"op":"inverse","input":ident(out),"patch":ident(edit.inverse)}))
    restored=backend.apply(out,edit.inverse)
    put(root,"CALL2_TRANSCRIPT.json",js(backend.transcripts[-1]))
    put(root,"private/ACTUAL_RESTORED_HEAD.bin",restored)
    original=restored_parent(parent,restored,read(c["parent"],4*1024**2))
    put(root,"private/RESTORED_PARENT.json.gz",original.artifact)
    need((root/"private/RESTORED_PARENT.json.gz").read_bytes()==parent.artifact,"exact original compressed-byte restoration")
    need(read(c["candidate"],4*1024**2)==target.artifact and backend.attempted_calls==2,"immutable candidate and exact call count")
    elapsed=time.monotonic()-start;need(elapsed<=10,"scientific completion bound")
    result={"schema":"b4-actual-native-edit-inverse-v1","status":"PASS_EXACT_EDIT_AND_INVERSE","candidate_ordinal":4,
      "changed_indices":changed,"native_calls":backend.attempted_calls,"physical_words_each_direction":196,
      "forward_all196_words_equal":out==target.payload,"inverse_all196_words_equal":restored==parent.payload,
      "parent_artifact":ident(parent.artifact),"parent_canonical":ident(parent.canonical),"parent_payload":ident(parent.payload),
      "candidate_artifact":ident(target.artifact),"candidate_canonical":ident(target.canonical),"candidate_payload":ident(target.payload),
      "whole_parent_gzip_restored_exact":True,"original_files_unchanged":True,
      "native_image":ident(assets["image"]),"native_build":ident(assets["receipt"]),"native_source":ident(assets["source"]),
      "transcripts":backend.transcripts,"elapsed_seconds":elapsed,"CPU_seconds":time.process_time()-cpu,
      "ABI":{"system":platform.system(),"machine":platform.machine(),"python":platform.python_version(),"libc":list(platform.libc_ver()),"pointer_bits":64,"word_bits":64,"byteorder":sys.byteorder},
      "new_model_forward":0,"new_DP":0,"new_training":0,"new_compile":0,"controller_transitions":0,
      "scope":"exact physical edit and inverse of previously evaluated development candidate; no new objective verification or production transaction",
      "production_adoption":False}
    rid=put(root,"RESULTS.json",js(result))
    manifest=[{"path":str(p.relative_to(root)),**ident(p.read_bytes())} for p in sorted(root.rglob("*")) if p.is_file()]
    mid=put(root,"MANIFEST.json",js({"schema":"b4-native-original-output-manifest-v1","files":manifest}))
    put(root,"COMPLETE.json",js({"status":result["status"],"result":rid,"manifest":mid,"native_calls":2}))
    print(json.dumps(result),flush=True)
if __name__=="__main__":main(sys.argv[1],json.loads(sys.argv[2]))
