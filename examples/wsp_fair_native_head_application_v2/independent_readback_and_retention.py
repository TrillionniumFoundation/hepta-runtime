import base64,hashlib,io,json,lzma,os,struct,tarfile,time
from pathlib import Path
base=Path("/tmp/wsp_fair_native_head_application_20261215_5177_v2")
root=base/"run_v1"
start=time.monotonic()
checks=0
def check(ok,message):
    global checks
    checks+=1
    if not ok:raise ValueError(message)
def ident(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
manifest=json.loads((root/"OUTPUT_MANIFEST.json").read_bytes())
allfiles={str(p.relative_to(root)):p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}
check(set(allfiles)==set(manifest["files"])|{"OUTPUT_MANIFEST.json","COMPLETE.json"},"file set")
for rel,expected in manifest["files"].items():check(ident(allfiles[rel])==expected,"manifest:"+rel)
complete=json.loads(allfiles["COMPLETE.json"]);result=json.loads(allfiles["RESULTS.json"])
check(ident(allfiles["RESULTS.json"])==complete["result"],"complete result")
check(complete["status"]==result["status"]=="PASS_PHYSICAL_HEAD_REPLAY_AND_INVERSE","pass status")
check(result["native"]=={"intent_upper_bound":4,"ffi_attempts":4,"ffi_returns":4,"successful_status":4},"exact call count")
percall=[]
for label in ["LP_forward","LP_inverse","PG_forward","PG_inverse"]:
    p="private/calls/"+label+"/"
    base_words=list(struct.unpack("<196Q",allfiles[p+"BASE_BEFORE.bin"]))
    patch=allfiles[p+"PATCH_BEFORE.bin"]
    entries=list(struct.iter_unpack("<QQQ",patch))
    check(len(entries)==(147 if label.startswith("LP") else 98),"patch count")
    check([x[0] for x in entries]==sorted(set(x[0] for x in entries)),"ordered unique")
    expected=base_words[:]
    for idx,old,new in entries:
        check(idx<147 and expected[idx]==old and old!=new,"patch old/protected")
        expected[idx]=new
    actual=struct.unpack("<196Q",allfiles[p+"OUTPUT.bin"])
    for k,(x,y) in enumerate(zip(expected,actual)):check(x==y,label+" word "+str(k))
    check(allfiles[p+"BASE_AFTER.bin"]==allfiles[p+"BASE_BEFORE.bin"],"readonly base")
    check(allfiles[p+"PATCH_AFTER.bin"]==patch,"readonly patch")
    returned=json.loads(allfiles[p+"RETURN.json"])
    percall.append({"call":label,"changed_records":len(entries),"words_checked":196,"return_record":returned})
pins=json.loads((base/"source_v2/INPUT_PINS.json").read_bytes())
for arm in ["LP","PG"]:
    fw="private/calls/"+arm+"_forward/"
    inv="private/calls/"+arm+"_inverse/"
    check(allfiles[fw+"OUTPUT.bin"]==allfiles[inv+"BASE_BEFORE.bin"],"inverse uses actual forward")
    check(allfiles[inv+"OUTPUT.bin"]==allfiles[fw+"BASE_BEFORE.bin"],"exact inverse")
    check(ident(allfiles["private/"+arm+"/NATIVE_CANONICAL.json"])==pins["checkpoints"][arm]["canonical"],"full target")
    check(ident(allfiles["private/"+arm+"/RESTORED_CANONICAL.json"])==pins["checkpoints"]["A"]["canonical"],"full restore")
for key,item in pins["checkpoints"].items():check(ident(Path(item["path"]).read_bytes())==item["artifact"],"original unchanged:"+key)
review={"schema":"wsp-native-head-v2-independent-readback-v1","status":"PASS","checks":checks,"native_calls":0,"model_decodes":0,"new_model_forward":0,"new_DP":0,"new_training":0,"all_word_comparisons":784,"full_canonical_identity_checks":4,"manifest_files_verified":len(manifest["files"]),"original_gzip_readbacks":3,"call_records":percall,"elapsed_seconds":time.monotonic()-start,"scope":"Independent integer patch replay over retained before/after bytes plus raw canonical and original-container identity checks. No new native call."}
reviewraw=(json.dumps(review,sort_keys=True,indent=2)+"\n").encode()
with (base/"INDEPENDENT_READBACK.json").open("xb") as f:f.write(reviewraw);f.flush();os.fsync(f.fileno())
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode="w") as tar:
    entries={"run_v1/"+k:v for k,v in allfiles.items()}
    for n in ["DISPATCH_INTENT.json","DISPATCH_RECEIPT.json","STAGE_RECEIPT.json","INDEPENDENT_READBACK.json"]:entries["metadata/"+n]=(base/n).read_bytes()
    for name,raw in sorted(entries.items()):
        info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o644;info.mtime=0
        tar.addfile(info,io.BytesIO(raw))
archive=lzma.compress(buf.getvalue(),preset=3)
with (base/"PRIVATE_NATIVE_ORIGINALS.tar.xz").open("xb") as f:f.write(archive);f.flush();os.fsync(f.fileno())
print(json.dumps({"review":review,"review_content":reviewraw.decode(),"archive":{"name":"PRIVATE_NATIVE_ORIGINALS.tar.xz",**ident(archive),"members":len(entries),"original_output_members":len(allfiles),"uncompressed_original_bytes":sum(map(len,allfiles.values()))},"archive_base64":base64.b64encode(archive).decode()},sort_keys=True))
