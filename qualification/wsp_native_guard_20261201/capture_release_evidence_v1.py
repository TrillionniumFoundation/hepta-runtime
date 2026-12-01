#!/usr/bin/env python3
"""Capture completed published-release native MCP receipts; no model execution."""
import gzip,hashlib,io,json,lzma,os,stat,struct,zipfile
from pathlib import Path
BASE=Path("/home/qian-qi/hepta-runtime-wsp-b49-actual-20261201-3fa")
RUN=BASE/"actual-v5-owner39ad-release"
OUT=BASE/"evidence-v6-owner39ad-release"
sha=lambda b:hashlib.sha256(b).hexdigest()
encode=lambda x:json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def capture(p):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        assert stat.S_ISREG(st.st_mode) and st.st_nlink==1
        raw=f.read();end=os.fstat(f.fileno())
    assert (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(end.st_dev,end.st_ino,end.st_size,end.st_mtime_ns,end.st_ctime_ns)
    assert len(raw)==st.st_size
    return raw
def write_new(p,b):
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def parameters(m):
    n=m["network"]
    return [x for row in n["w1"] for x in row]+n["b1"]+[x for row in n["w2"] for x in row]+n["b2"]
def packed(v):return b"".join(struct.pack("<d",x) for x in v)
def main():
    OUT.mkdir(mode=0o700,exist_ok=False)
    files={}
    for d,dirs,names in os.walk(RUN,followlinks=False):
        for sub in dirs:assert not (Path(d)/sub).is_symlink()
        for name in names:
            p=Path(d)/name
            files["actual/"+p.relative_to(RUN).as_posix()]=capture(p)
    fixed={
      "release_driver_v1.py":(BASE/"release-driver-v1/release_driver_v1.py","528d3f1ec5fd669345015603a9195e0452cbb0047aca40a6d6dd2ac410f5497a"),
      "SOURCE_BOUND_PACKAGE_MANIFEST.json":(BASE/"release-package-v1-owner39ad/manifest.json","f18cb7c4a57b2a929c697fc4d11e84a810aec390499a472e5f5522a8952f285d"),
      "SOURCE_BOUND_PACKAGE_CAPTURE.json":(BASE/"release-package-v1-owner39ad/CAPTURE_RECEIPT.json","f7499d0d894ed492bed416cbe778314cebb344787e455136c7261e4ed18be1d0"),
      "FINAL_CI_AND_REVIEW.zip":(BASE/"final-index-v1-owner39ad/Hepta_Native_Guard_Final_Index_20261201.zip","2b8cbf846c27e3e5672230c0865087e8fa7aed0d4edb212bd7829b672b00337b"),
      "INPUT_MANIFEST.json":(BASE/"input-v3-owner39ad/INPUT_MANIFEST.json","52e905674372f384cad797e1b38c77eb49ae843c4d3bd144b20c7feb8c7d43ee"),
      "pinned_mcp_helper.py":(BASE/"input-v3-owner39ad/actual_b49_guard_owner_v3.py","f5ad5490b23d50e686dc9cce1336dbd77a6ef2d5507081d602277c76263f5c72")}
    for n,(p,digest) in fixed.items():
        b=capture(p);assert sha(b)==digest;files[n]=b
    pins=json.loads(files["INPUT_MANIFEST.json"])
    original=capture(BASE/"input-v3-owner39ad/KEEP.MODEL.json.gz")
    candidate=capture(BASE/"input-v3-owner39ad/B49_ACTION_REPAIR.MODEL.json.gz")
    assert sha(original)==pins["files"]["KEEP.MODEL.json.gz"]["sha256"]
    assert sha(candidate)==pins["files"]["B49_ACTION_REPAIR.MODEL.json.gz"]["sha256"]
    source_json=gzip.decompress(original);candidate_json=gzip.decompress(candidate)
    assert sha(source_json)==pins["baseline_json_sha256"] and sha(candidate_json)==pins["candidate_json_sha256"]
    source_words=packed(parameters(json.loads(source_json)))
    candidate_words=packed(parameters(json.loads(candidate_json)))
    result=json.loads(files["actual/RESULT.json"])
    assert result["source_commit"]=="39ad6a9e3fad899e11999c18c8a32fe23fb2961d"
    assert result["binary_sha256"]=="c94007b3e65a37ea0e599bb0741a77cdfc49d3fdbd05634f1de5a08f6a0103b7"
    assert result["status"]=="PUBLISHED_RELEASE_ACTUAL_NATIVE_GUARD_PASS"
    checks=[]
    for label,expected in (("original980",True),("bad_transfer",False)):
        prefix="actual/"+label+"/"
        rt=json.loads(files[prefix+"ROUNDTRIP_RESULT.json"])
        calls=json.loads(files[prefix+"CALL_MANIFEST.json"])
        assert calls["exit_code"]==0
        for call in calls["calls"]:
            b=files[prefix+call["path"]];assert sha(b)==call["sha256"]
            record=json.loads(b)
            assert record["source_commit"]==result["source_commit"] and record["binary_sha256"]==result["binary_sha256"]
            assert record["request"]["method"]==call["method"]
        assert rt["accepted"] is expected and rt["restored_original_bytes"] is True
        assert rt["candidate"]["reused"] is False and rt["restoration"]["reused"] is False
        src=files[prefix+"KEEP.lossless.safetensors"]
        rel_candidate=Path(rt["candidate"]["artifact_path"]).relative_to(RUN).as_posix()
        rel_inverse=Path(rt["restoration"]["artifact_path"]).relative_to(RUN).as_posix()
        aft=files["actual/"+rel_candidate];back=files["actual/"+rel_inverse]
        assert back==src and sha(src)=="79d0c469c92ee0e06ed2a079b7c4db248071aad49531223ff45f7e93ba19ac71"
        assert sha(aft)=="926604dc1568b783044915e6d5439ad2e88393cda886f29021f1770b7a881c4d"
        h=8+struct.unpack("<Q",src[:8])[0]
        assert src[:h]==aft[:h] and src[h:]==source_words and aft[h:]==candidate_words
        assert len(src[h:])==4324*8
        meta=json.loads(src[8:h])["__metadata__"]
        assert meta["original_checkpoint_json"].encode()==source_json
        quality=rt["quality"]
        if expected:
            assert quality["states_enumerated"]==980 and quality["all_state_gross_noninferiority"] is True
            assert quality["uniform_cohort_mean_net_gain_lower"]>0
        else:
            assert quality["states_enumerated"]==679
            assert quality["worlds"][0]["reason"]=="STOP_OR_CONTINUATION_ACTION_CHANGED"
        checks.append({"session":label,"calls":len(calls["calls"]),"accepted":expected,
          "exit_code":0,"fresh_candidate":True,"fresh_inverse":True,
          "all_4324_words_verified":True,"inverse_complete_bytes_verified":True,
          "root_source_unchanged":True,"states_enumerated":quality["states_enumerated"]})
    with zipfile.ZipFile(io.BytesIO(files["FINAL_CI_AND_REVIEW.zip"])) as z:
        log=z.read("CI_EXACT_HEAD_COMPLETE.log")
        assert len(log)==1339426 and sha(log)=="174de3abf0e8e0540828aae0cc4a1a723bf426622fd50ba67e59b81c21c97988"
    audit={"schema":"hepta.published-release-native-evidence-readback.v1","status":"PASS",
      "source_commit":result["source_commit"],"binary_sha256":result["binary_sha256"],
      "sessions":checks,"scientific_new_world_count":0,"production_deployment":False,
      "debug_bundle_sha256":"5cff14b36182744f52fa2e9c48f6d4e3b71439118300c75d289a8f2ad8ceeea8",
      "debug_library_file_id":"libfile_fde3_f-8c07d85c49b88191aa9ce1991e429f4d_2a707b49f4e88191b36ca8a6f555e3a2",
      "limits":["narrow B49 stopping retention guard","finite disclosed schedules only",
        "represented raw branch and fee words","no process-crash compensation guarantee",
        "STOP/action refusal is not by itself proof of negative state value"]}
    files["INDEPENDENT_READBACK.json"]=encode(audit)
    self_raw=capture(Path(__file__));files["capture_release_evidence_v1.py"]=self_raw
    manifest={"schema":"hepta.raw-native-release-evidence-contents.v1","source_commit":result["source_commit"],
      "captured_regular_files_once":True,"all_files":{n:{"bytes":len(b),"sha256":sha(b)} for n,b in sorted(files.items())}}
    files["CONTENTS.json"]=encode(manifest)
    dst=OUT/"Hepta_Published_B49_Native_Guard_20261201.zip"
    with zipfile.ZipFile(dst,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for n,b in sorted(files.items()):z.writestr(n,b)
    with dst.open("rb") as f:os.fsync(f.fileno())
    archive=capture(dst)
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        assert set(z.namelist())==set(files)
        for n,b in files.items():assert z.read(n)==b
    transport=lzma.compress(archive,preset=6);write_new(OUT/"evidence.zip.xz",transport)
    receipt={"path":str(dst),"bytes":len(archive),"sha256":sha(archive),
      "members":len(files),"uncompressed_bytes":sum(map(len,files.values())),
      "transport_path":str(OUT/"evidence.zip.xz"),"transport_bytes":len(transport),
      "transport_sha256":sha(transport),"independent_readback_sha256":sha(files["INDEPENDENT_READBACK.json"]),
      "capture_source_sha256":sha(self_raw),"new_model_executions":0}
    write_new(OUT/"PACK_RECEIPT.json",encode(receipt));print(json.dumps(receipt),flush=True)
if __name__=="__main__":main()
