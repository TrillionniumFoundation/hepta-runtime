"""Preserve already completed C1 guard evidence. Metadata only; never import target code."""
from pathlib import Path, PurePosixPath
import hashlib, json, os, zipfile

BASE = Path("/workspace/scratch/bd719729a748/recovery_2243")
OUT = BASE / "moment_guard_c1_complete_v1"
PAY = OUT / "payload"
recipe = json.loads((OUT / "ARCHIVE_PREPARATION_INPUTS.json").read_text())
PAY.mkdir(exist_ok=False)
origins = {}
def dig(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob_sha":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def put(rel,b,origin):
    q=PurePosixPath(rel)
    if q.is_absolute() or ".." in q.parts or not q.parts:
        raise ValueError("invalid archive path")
    p=PAY.joinpath(*q.parts)
    if p.exists():
        if p.read_bytes()!=b:
            raise AssertionError("conflicting original bytes: "+rel)
    else:
        p.parent.mkdir(parents=True,exist_ok=True)
        with p.open("xb") as f:
            f.write(b); f.flush(); os.fsync(f.fileno())
    origins.setdefault(rel,[]).append(origin)
roots = {
"draft_r1":"moment_guard_c1_draft_v1",
"draft_r2":"moment_guard_c1_draft_v2",
"external_v1":"moment_guard_c1_external_v1",
"external_v2":"moment_guard_c1_external_v2",
"build_r2_once":"moment_guard_c1_build_r2_once"
}
root_counts={}
for prefix,dirname in roots.items():
    root=BASE/dirname
    count=0
    for p in sorted(root.rglob("*")):
        if p.is_symlink(): raise AssertionError("symlink input")
        if p.is_file():
            put(prefix+"/"+p.relative_to(root).as_posix(),p.read_bytes(),
                {"kind":"ORIGINAL_LOCAL_FILE","path":str(p)})
            count+=1
    root_counts[prefix]=count
for dst,src in (
("PRESERVATION_MANIFEST.json","PRESERVATION_MANIFEST.json"),
("PRESERVATION_MANIFEST.v2.json","PRESERVATION_MANIFEST.v2.json"),
("draft_r1/GIT_PRESERVATION_MANIFEST.json","R1_GIT_PRESERVATION_MANIFEST.json")):
    p=OUT/"preserved_manifest_bytes"/src
    put(dst,p.read_bytes(),{"kind":"ORIGINAL_BYTES_RECOVERED_FROM_VERIFIED_GIT_AND_AGENT_STORE",
                           "recovery_file":str(p)})
for group in ("prior53","r1_original20"):
    for e in recipe[group]:
        d=dig((PAY/e["path"]).read_bytes())
        for k in ("bytes","sha256","git_blob_sha"):
            if d[k]!=e[k]: raise AssertionError(group+" mismatch: "+e["path"]+" "+k)
reviewroot=BASE/"moment_guard_c1_actual_review_v1"
zp=reviewroot/"MOMENT_GUARD_C1_NATIVE_ACTUAL_REVIEW.zip"
zb=zp.read_bytes()
if dig(zb)["sha256"]!="f29b92cfbf5c5522d61dc3c607143636aa109896c8a1c939e37141d0f6fcd8c4":
    raise AssertionError("review ZIP mismatch")
with zipfile.ZipFile(zp) as z:
    if len(z.infolist())!=277 or z.testzip() is not None:
        raise AssertionError("review ZIP membership/CRC")
    names=z.namelist()
    if len(set(names))!=277: raise AssertionError("duplicate ZIP member")
    mb=z.read("DELIVERY_MANIFEST.json")
    if dig(mb)["sha256"]!=recipe["shadow_manifest_sha256"]:
        raise AssertionError("review manifest")
    m=json.loads(mb)
    if len(m["files"])!=276: raise AssertionError("review descriptor count")
    entries={e["path"]:e for e in m["files"]}
    if set(names)!=set(entries)|{"DELIVERY_MANIFEST.json"}:
        raise AssertionError("review exact namespace")
    for name in names:
        b=z.read(name); d=dig(b)
        if name in entries:
            for k in ("bytes","sha256"):
                if d[k]!=entries[name][k]: raise AssertionError("review bytes "+name)
            if "git_blob_sha1" in entries[name] and d["git_blob_sha"]!=entries[name]["git_blob_sha1"]:
                raise AssertionError("review git identity "+name)
        if name.startswith("original_worker/"):
            rel="draft_r2/actual_once/"+name.removeprefix("original_worker/")
        elif name.startswith("original_outer/"):
            rel="external_v2/actual_once/"+name.removeprefix("original_outer/")
        elif name.startswith("original_origin/"):
            rel="external_v2/"+name.removeprefix("original_origin/")
        else:
            rel="independent_actual_review/"+name
        put(rel,b,{"kind":"ORIGINAL_MEMBER_OF_VERIFIED_INDEPENDENT_REVIEW_ARCHIVE",
                   "archive":str(zp),"member":name,"source_tree":recipe["shadow_actual_tree"]})
rows=[]
for p in sorted(PAY.rglob("*")):
    if p.is_file():
        rel=p.relative_to(PAY).as_posix()
        b=p.read_bytes()
        rows.append(dict(path=rel,**dig(b),encoding="base64" if p.suffix in (".o",".so") else "utf-8",
                         origins=origins[rel]))
dup={}
for e in rows: dup.setdefault(e["sha256"],[]).append(e["path"])
inv={"schema":"hepta.moment-guard-c1.final-original-inventory.v1",
     "files":rows,"file_count":len(rows),"total_bytes":sum(x["bytes"] for x in rows),
     "original_root_file_counts":root_counts,"prior53_preserved":True,"r1_original20_preserved":True,
     "independent_review_zip_all277_members_byte_verified":True,
     "duplicate_identity_groups":[v for v in dup.values() if len(v)>1],
     "packaging_new_target_loads":0,"packaging_new_native_calls":0,"packaging_new_compiler_runs":0}
raw=(json.dumps(inv,indent=2,ensure_ascii=False)+"\n").encode()
p=OUT/"ORIGINAL_INVENTORY.json"
with p.open("xb") as f: f.write(raw); f.flush(); os.fsync(f.fileno())
for d in sorted((p for p in PAY.rglob("*") if p.is_dir()),reverse=True):
    fd=os.open(d,os.O_RDONLY); os.fsync(fd); os.close(fd)
for d in (PAY,OUT):
    fd=os.open(d,os.O_RDONLY); os.fsync(fd); os.close(fd)
print(json.dumps({"file_count":len(rows),"total_bytes":inv["total_bytes"],
 "inventory":dig(raw),"root_counts":root_counts,"all_prior53_and_r1_20_preserved":True,
 "review_zip277_verified":True,"native_or_model_or_compiler_calls":0}))
