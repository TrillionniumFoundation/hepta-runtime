#!/usr/bin/env python3
"""Read exact postmerge Actions artifact bytes; execute no product code."""
import gc,gzip,hashlib,json,os,pathlib,stat,time,traceback,zipfile,zlib
BASE=pathlib.Path("/tmp/runtime-postmerge-7a32775-audited-38b4-v1")
ROOT=BASE/"readback-v2"
ROOT.mkdir(exist_ok=False)
ARCHIVE=BASE/"original.zip"
START=time.monotonic_ns()
EXPECTED_SIZE=151117255
EXPECTED_SHA="c995338b45897495c9e03b070338dd3f7cc61fdade98be1ba601d3633148ebcc"
EXPECTED_GIT="1a7a567302e1ce8d35b8b5b0db0e214e576c6837"
def enc(v): return (json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def stamp(s):return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_nlink)
initial=ARCHIVE.lstat();assert stat.S_ISREG(initial.st_mode) and initial.st_nlink==1 and initial.st_size==EXPECTED_SIZE
download=json.loads((BASE/"DOWNLOAD.json").read_bytes())
assert download["sha256"]==EXPECTED_SHA and download["git_blob"]==EXPECTED_GIT and download["bytes"]==EXPECTED_SIZE
assert [initial.st_dev,initial.st_ino,initial.st_size,initial.st_mtime_ns,initial.st_ctime_ns]==[download["physical"][k] for k in ("dev","ino","size","mtime_ns","ctime_ns")]
selected={"hia-common-cold.json","hia-common-cold.cold/process-owner.json","hia-common-cold.cold/process-owner.json.request.json","hia-common-cold.cold/qualification.json","hia-common-cold.cold/request.json","hia-common-language.assertions.json","hia-typed-workspace-installed/selection.json","hia-typed-workspace-installed/refusals.json","hia-typed-workspace-agent/selection.json"}
rows=[]; kept=[]; projections={}; outcome={"schema":"runtime.postmerge7a.audited-original-readback.v1","status":"READING","run_id":49517351145,"job_id":152447414474,"artifact_id":16873805775,"archive":{k:download[k] for k in ("bytes","sha256","git_blob")},"native_reexecuted":False,"product_imports":False,"premerge_result_substituted":False}
try:
 with zipfile.ZipFile(ARCHIVE) as z:
  infos=z.infolist();names=[i.filename for i in infos]
  assert len(infos)==len(set(names))==5927
  assert sum(i.file_size for i in infos)==672937728
  for info in infos:
   name=info.filename;p=pathlib.PurePosixPath(name)
   assert p.as_posix()==name and not p.is_absolute() and all(x not in ("",".","..") for x in name.split("/")) and "\\" not in name
   assert not info.is_dir() and not stat.S_ISLNK(info.external_attr>>16)
   h=hashlib.sha256();g=hashlib.sha1(b"blob "+str(info.file_size).encode()+b"\0");crc=0;n=0
   with z.open(info) as f:
    while True:
     raw=f.read(1048576)
     if not raw:break
     n+=len(raw);h.update(raw);g.update(raw);crc=zlib.crc32(raw,crc)
   assert n==info.file_size and crc==info.CRC
   row={"path":name,"bytes":n,"sha256":h.hexdigest(),"git_blob":g.hexdigest(),"zip_mode":info.external_attr>>16,"crc32":crc}
   rows.append(row)
   keep=(name.startswith("hia-common-stage/") and name.count("/")==1) or name in selected
   keep=keep or (name.startswith("hia-common-cold.cold/qualification.evidence/") and pathlib.PurePosixPath(name).name in {r+s for r in ("B0","B1","B2","B3","M1","M2","M3") for s in (".receipt.json",".request.json")})
   if keep and n<2000000:
    raw=z.read(info);assert pin(raw)=={k:row[k] for k in ("bytes","sha256","git_blob")}
    target=ROOT/"originals"/name;target.parent.mkdir(parents=True,exist_ok=True)
    with target.open("xb") as f:f.write(raw)
    kept.append(row)
  by={r["path"]:r for r in rows}
  def document(name):
   raw=z.read(name)
   assert pin(raw)=={k:by[name][k] for k in ("bytes","sha256","git_blob")}
   return json.loads(raw)
  def describe(v):
   result={"keys":list(v),"scalars":{k:x for k,x in v.items() if isinstance(x,(str,int,float,bool,type(None)))}}
   for k in ("counts","scope","claims","checks","sources","sources_after","source_manifest","process_owner"):
    if k in v:
     x=v[k]
     if k=="checks":
      result[k]={"count":len(x),"all_true":all(a is True for a in x.values()) if isinstance(x,dict) else None}
     elif k in ("sources","sources_after","source_manifest"):
      result[k]={"type":type(x).__name__,"count":len(x),"keys":list(x)[:20] if isinstance(x,dict) else None}
     elif k=="process_owner":result[k]=x
     else:result[k]=x
   return result
  for name in ("hia-common-cold.json","hia-common-cold.cold/qualification.json","hia-common-language.json","hia-common-native/report.json"):
   v=document(name);projections[name]={"original":by[name],"projection":describe(v)}
   if name=="hia-common-native/report.json":
    projections[name]["source_identity_equal"]=v["sources"]==v["sources_after"]
    detail={k:v[k] for k in ("schema","status","checks","cleanup_errors","elapsed_ns","runtime_binary_sha256","cold_report_sha256","cold_source_binding","scope","sources","sources_after","runtime_catalog_crosscheck") if k in v}
    (ROOT/"INTEGRATION-PROJECTION.json").write_bytes(enc({"derived_projection_not_original":True,"original":by[name],"fields":detail}))
   del v;gc.collect()
  cold=document("hia-common-cold.json");inner=document("hia-common-cold.cold/qualification.json")
  owner=document("hia-common-cold.cold/process-owner.json");request_raw=z.read("hia-common-cold.cold/process-owner.json.request.json");request=json.loads(request_raw)
  stage=document("hia-common-stage/stage-outcomes.json")
  source={k:z.read("hia-common-stage/"+k+".txt").decode().strip() for k in ("runtime-commit","runtime-tree","hepta-commit","hepta-tree")}
  assert source=={"runtime-commit":"7a32775a041bc6c6590fd545ba81775e61a053e4","runtime-tree":"d034b229c582238e982be53090e7c546e7f0d43a","hepta-commit":"58062c5f39e73b652f1979e979e4a7908203dcc6","hepta-tree":"308d61456d9765d0cf095b9001f0f3b813edab7d"}
  assert stage["runtime_source"]==source["runtime-commit"] and stage["hepta_source"]==source["hepta-commit"]
  assert stage["status"]=="PASS" and all(v=="success" for v in stage["original_stage_outcomes"].values()) and all(v=="success" for v in stage["typed_stage_outcomes"].values())
  assert cold["status"]=="COLD_SELFHOST_REPLAY_PASS" and len(cold["checks"])==11 and all(v is True for v in cold["checks"].values())
  assert cold["nested_report_sha256"]==by["hia-common-cold.cold/qualification.json"]["sha256"]
  assert cold["qualification_wall_limit_seconds"]==request["qualification_seconds"]==owner["qualification_seconds"]==180
  assert cold["cleanup_wall_limit_seconds"]==request["cleanup_seconds"]==owner["cleanup_seconds"]==3
  assert owner["returncode"]==0 and owner["timed_out"] is False and owner["exit_observed_before_deadline"] is True
  assert owner["cleanup"]["complete"] is True and owner["cleanup"]["observed_echild"] is True and owner["cleanup"]["leader_reaped"] is True
  assert owner["request_sha256"]==hashlib.sha256(request_raw).hexdigest()
  checks=inner.get("checks"); phases=inner.get("phase_index")
  outcome.update(status="COMPLETE_READBACK_PASS",source=source,files=len(rows),expanded_bytes=sum(r["bytes"] for r in rows),full_crc_sha_git_readback=True,selected_originals=kept,stage_outcomes=stage,cold={"outer_status":cold["status"],"outer_checks":len(cold["checks"]),"wall_elapsed_ns":cold["wall_elapsed_ns"],"inner_keys":list(inner),"inner_elapsed_ns":inner.get("elapsed_ns",inner.get("wall_elapsed_ns")),"inner_checks":len(checks) if checks is not None else None,"generation_sha256":cold["generation_sha256"],"modified_generation_sha256":cold["modified_generation_sha256"],"owner":owner,"request":request})
  outcome["all_archive_member_names_classified_no_extraction"]=True
  outcome["large_selected_originals_remain_in_exact_original_zip"]=[r for r in rows if r["path"] in selected and r["bytes"]>=2000000]
  outcome["prior_data_reader_failure_preserved"]="readback-v1 extraction selection incorrectly required the 34,098,145-byte original qualification JSON to be below 2MB; no native or original artifact changed"
 assert stamp(ARCHIVE.lstat())==stamp(initial)
 outcome["archive_physical_before_after_equal"]=True
except BaseException:
 outcome["status"]="READBACK_FAILED";outcome["error"]=traceback.format_exc();raise
finally:
 manifest=enc({"schema":"runtime.postmerge7a.complete-artifact-members.v1","archive":outcome["archive"],"files":rows})
 (ROOT/"MANIFEST.json.gz").write_bytes(gzip.compress(manifest,mtime=0))
 outcome["complete_member_manifest"]=pin(manifest)
 outcome["elapsed_ns"]=time.monotonic_ns()-START
 (ROOT/"READBACK.json").write_bytes(enc(outcome))
 (ROOT/"PROJECTIONS.json").write_bytes(enc(projections))
 print(json.dumps({k:outcome.get(k) for k in ("status","files","expanded_bytes","elapsed_ns","archive_physical_before_after_equal")}))
