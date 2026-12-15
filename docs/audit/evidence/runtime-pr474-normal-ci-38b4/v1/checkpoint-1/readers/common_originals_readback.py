from pathlib import Path
import base64,hashlib,json,zipfile
p=Path("/tmp/runtime-pr474-readback-38b4-v2")
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
with zipfile.ZipFile(p/"common.original.zip") as z:
 names=z.namelist(); needed=["hia-common-stage/stage-outcomes.json","hia-common-cold.json","hia-common-cold.cold/process-owner.json","hia-common-cold.cold/qualification.json","hia-common-language.json","hia-common-native/report.json"]
 blobs={n:z.read(n) for n in needed};o={n:json.loads(b) for n,b in blobs.items()}
 s=o[needed[0]];c=o[needed[1]];own=o[needed[2]];q=o[needed[3]];l=o[needed[4]];i=o[needed[5]]
 assert s["status"]=="PASS" and s["runtime_source"]=="91eb6262ee4e0d5f3a67eec7325732180b8e5a04" and s["hepta_source"]=="208aaa493ddcb8f29aa8d2e64afe989eec9fd631"
 assert all(x=="success" for x in s["original_stage_outcomes"].values()) and all(x=="success" for x in s["typed_stage_outcomes"].values())
 assert c["status"]=="COLD_SELFHOST_REPLAY_PASS" and c["returncode"]==0 and all(v is True for v in c["checks"].values())
 assert c["qualification_wall_limit_seconds"]==180 and c["cleanup_wall_limit_seconds"]==3
 assert own["returncode"]==0 and own["timed_out"] is False and own["cleanup"]["complete"] is True and own["cleanup"]["observed_echild"] is True
 assert pin(blobs[needed[2]])["sha256"]==c["process_owner"]["receipt_sha256"]
 assert pin(blobs[needed[3]])["sha256"]==c["nested_report_sha256"]
 assert q["status"]=="SELF_HOSTED_FIXED_CORE_PASS" and len(q["checks"])==5049 and all(v is True for v in q["checks"].values())
 assert c["source_manifest"]==q["source_manifest"]
 prefix="hia-common-cold.cold/source/"
 actual={x[len(prefix):]:hashlib.sha256(z.read(x)).hexdigest() for x in names if x.startswith(prefix) and not x.endswith("/")}
 assert actual==c["source_manifest"],"complete actual source export mismatch"
 assert i["status"]=="PASS" and len(i["checks"])==15 and all(v is True for v in i["checks"].values()) and i["cleanup_errors"]==[]
 assert i["sources"]==i["sources_after"]
 assert i["sources"]["runtime"]=={"commit":"91eb6262ee4e0d5f3a67eec7325732180b8e5a04","tree":"6714f8d293ce4a2e566458d4be1655f8014e1b12"}
 assert i["sources"]["hepta"]=={"commit":"208aaa493ddcb8f29aa8d2e64afe989eec9fd631","tree":"15b647f548d944d1bbad03a3a0cfd61b76ffec28"}
 assert pin(blobs[needed[1]])["sha256"]==i["cold_report_sha256"]
 assert l["status"]=="SELFHOST_LANGUAGE_COVERAGE_PASS"
 result={"schema":"hepta-runtime.pr474-common-originals-canonical.v1","status":"ORIGINAL_ARTIFACT_READBACK_PASS","runtime_source":s["runtime_source"],"hepta_source":s["hepta_source"],"run":49556252303,"job":152583491206,"artifact":json.loads((p/"COMMON-READBACK.json").read_text())["archive"],"member_count":5299,"expanded_bytes":486820571,"stages":s,"cold":{"checks":len(c["checks"]),"wall_elapsed_ns":c["wall_elapsed_ns"],"qualification_limit_seconds":180,"cleanup_limit_seconds":3,"inner_elapsed_ns":q["elapsed_ns"],"inner_checks":len(q["checks"]),"source_export_files":len(actual),"source_export_all_bytes_exact":True,"hidden_workflow_files":[x for x in actual if x.startswith(".github/")],"owner_timed_out":own["timed_out"],"owner_cleanup":own["cleanup"],"generation_sha256":c["generation_sha256"],"modified_generation_sha256":c["modified_generation_sha256"]},"language":{"status":l["status"],"counts":l.get("counts"),"wall_elapsed_ns":l.get("wall_elapsed_ns")},"integration":{"checks":i["checks"],"elapsed_ns":i["elapsed_ns"],"calls":len(i["calls"]),"tools":len(i["tools_list"]),"sources_before":i["sources"],"sources_after":i["sources_after"],"source_reference_pairs_equal":True,"physical_full_tree_map_present_in_this_report":False,"installation":i["installation"],"scope":i["scope"],"old_operation_observation":i["old_operation_observation"],"typed_status":i["typed_workspace"]["status"],"typed_scope":i["typed_workspace"]["scope"],"cleanup_errors":i["cleanup_errors"]},"original_pins":{n:pin(b) for n,b in blobs.items()},"readback_product_executions":0,"qualification_transfer":{"hepta_main9821":False,"native1913":False,"production_deployment":False}}
 out=p/"COMMON-CANONICAL.json";out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n")
 export={"hygiene":{},"common":{"COMMON-CANONICAL.json":out.read_text()}}
 export["hygiene"]["HYGIENE-READBACK.json"]=(p/"HYGIENE-READBACK.json").read_text()
 raw=(p/"hygiene.original.zip").read_bytes()
 export["hygiene"]["ORIGINAL_ZIP.base64.json"]=json.dumps({"schema":"hepta-runtime.original-artifact-base64.v1","artifact_id":16886433197,"file_name":"hygiene.original.zip",**pin(raw),"base64":base64.b64encode(raw).decode()},indent=2)+"\n"
 with zipfile.ZipFile(p/"hygiene.original.zip") as hz:
  for x in hz.infolist():export["hygiene"]["originals/"+x.filename]=hz.read(x).decode()
 (p/"PUBLIC-SMALL-FILES.json").write_text(json.dumps(export,ensure_ascii=False))
 print(json.dumps({"status":result["status"],"canonical":pin(out.read_bytes()),"source_export_files":len(actual),"checks":len(q["checks"]),"cold_ns":c["wall_elapsed_ns"],"export_path":str(p/"PUBLIC-SMALL-FILES.json")}))
