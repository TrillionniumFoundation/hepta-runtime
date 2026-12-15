from pathlib import Path
import base64,hashlib,json,zipfile
p=Path("/tmp/runtime-pr474-postmerge-audited-readback-r39")
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
with zipfile.ZipFile(p/"audited.original.zip") as z:
 names=z.namelist(); needed=["hia-common-stage/stage-outcomes.json","hia-common-cold.json","hia-common-cold.cold/process-owner.json","hia-common-cold.cold/qualification.json","hia-common-language.json","hia-common-native/report.json"]
 blobs={n:z.read(n) for n in needed};o={n:json.loads(b) for n,b in blobs.items()}
 s=o[needed[0]];c=o[needed[1]];own=o[needed[2]];q=o[needed[3]];l=o[needed[4]];i=o[needed[5]]
 assert s["status"]=="PASS" and s["runtime_source"]=="ba5360fc033b82541e4d291b244910eedd581dc0" and s["hepta_source"]=="58062c5f39e73b652f1979e979e4a7908203dcc6"
 assert all(x=="success" for x in s["original_stage_outcomes"].values()) and all(x=="success" for x in s["typed_stage_outcomes"].values())
 assert c["status"]=="COLD_SELFHOST_REPLAY_PASS" and c["returncode"]==0 and all(v is True for v in c["checks"].values())
 assert c["qualification_wall_limit_seconds"]==180 and c["cleanup_wall_limit_seconds"]==3
 assert own["returncode"]==0 and own["timed_out"] is False and own["cleanup"]["complete"] is True and own["cleanup"]["observed_echild"] is True
 assert pin(blobs[needed[2]])["sha256"]==c["process_owner"]["receipt_sha256"]
 assert pin(blobs[needed[3]])["sha256"]==c["nested_report_sha256"]
 assert q["status"]=="SELF_HOSTED_FIXED_CORE_PASS" and len(q["checks"])==5149 and all(v is True for v in q["checks"].values())
 assert c["source_manifest"]==q["source_manifest"]
 prefix="hia-common-cold.cold/source/"
 actual={x[len(prefix):]:hashlib.sha256(z.read(x)).hexdigest() for x in names if x.startswith(prefix) and not x.endswith("/")}
 assert actual==c["source_manifest"],"complete actual source export mismatch"
 assert i["status"]=="PASS" and len(i["checks"])==117 and all(v is True for v in i["checks"].values()) and i["cleanup_errors"]==[]
 assert i["sources"]==i["sources_after"]
 assert i["sources"]["runtime"]=={"commit":"ba5360fc033b82541e4d291b244910eedd581dc0","tree":"6714f8d293ce4a2e566458d4be1655f8014e1b12"}
 assert i["sources"]["hepta"]=={"commit":"58062c5f39e73b652f1979e979e4a7908203dcc6","tree":"308d61456d9765d0cf095b9001f0f3b813edab7d"}
 assert pin(blobs[needed[1]])["sha256"]==i["cold_report_sha256"]
 assert l["status"]=="SELFHOST_LANGUAGE_COVERAGE_PASS"
 result={"schema":"hepta-runtime.pr474-postmerge-audited-originals-canonical.v1","status":"ORIGINAL_ARTIFACT_READBACK_PASS","runtime_source":s["runtime_source"],"hepta_source":s["hepta_source"],"run":49581247341,"job":152672948825,"artifact":json.loads((p/"AUDITED-READBACK.json").read_text())["archive"],"member_count":json.loads((p/"AUDITED-READBACK.json").read_text())["member_count"],"expanded_bytes":json.loads((p/"AUDITED-READBACK.json").read_text())["expanded_bytes"],"stages":s,"cold":{"checks":len(c["checks"]),"wall_elapsed_ns":c["wall_elapsed_ns"],"qualification_limit_seconds":180,"cleanup_limit_seconds":3,"inner_elapsed_ns":q["elapsed_ns"],"inner_checks":len(q["checks"]),"source_export_files":len(actual),"source_export_all_bytes_exact":True,"hidden_workflow_files":[x for x in actual if x.startswith(".github/")],"owner_timed_out":own["timed_out"],"owner_cleanup":own["cleanup"],"generation_sha256":c["generation_sha256"],"modified_generation_sha256":c["modified_generation_sha256"]},"language":{"status":l["status"],"counts":l.get("counts"),"wall_elapsed_ns":l.get("wall_elapsed_ns")},"integration":{"checks":i["checks"],"elapsed_ns":i["elapsed_ns"],"calls":len(i["calls"]),"tools":len(i["tools_list"]),"sources_before":i["sources"],"sources_after":i["sources_after"],"source_reference_pairs_equal":True,"physical_full_tree_map_present_in_this_report":False,"installation":i["installation"],"scope":i["scope"],"old_operation_observation":i["old_operation_observation"],"typed_status":i["typed_workspace"]["status"],"typed_scope":i["typed_workspace"]["scope"],"cleanup_errors":i["cleanup_errors"]},"original_pins":{n:pin(b) for n,b in blobs.items()},"readback_product_executions":0,"qualification_transfer":{"hepta_main9821":False,"native1913":False,"production_deployment":False}}
 out=p/"AUDITED-CANONICAL.json";out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n")
 print(json.dumps({"status":result["status"],"canonical":pin(out.read_bytes()),"source_export_files":len(actual),"checks":len(q["checks"]),"cold_ns":c["wall_elapsed_ns"],"integration_checks":len(i["checks"]),"output_path":str(out)}))
