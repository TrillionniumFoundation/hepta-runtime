from pathlib import Path
import json,re
p=Path("/tmp/runtime-pr474-readback-38b4-v2")
files=json.loads((p/"HELPER-PUBLIC-FILES.json").read_text())
out=json.loads(files["HELPER-ORIGINALS-READBACK.json"])
for row in out["observations"]:
 matches=[x for x in files if x.endswith("/ORIGINAL_ZIP.base64.json") and json.loads(files[x])["artifact_id"]==row["artifact_id"]]
 assert len(matches)==1
 label=matches[0].split("/")[0]
 def value(n):return files[label+"/originals/"+n]
 assert value("source-commit.txt").strip()=="91eb6262ee4e0d5f3a67eec7325732180b8e5a04"
 assert value("source-tree.txt").strip()=="6714f8d293ce4a2e566458d4be1655f8014e1b12"
 row["contract_profile"]=value("contract-profile.txt").strip();row["feature_mode"]=value("feature-mode.txt").strip()
 assert row["contract_profile"] in ("default","c703-native-v1") and row["feature_mode"] in ("all","no-default")
 rows=[x for x in value("selected-mode.log").splitlines() if re.search(r"\bPASS\b",x)]
 assert len(rows)==(165 if row["contract_profile"]=="default" else 155)
 assert value("format.log")==""
 row["actual_pass_lines"]=len(rows);row["actual_source_commit_and_tree_match"]=True
 row["original_owner_matching_pass_lines"]=[x for x in rows if any(s in x for s in ("observe_missing","original_owner","read_only_observation","observe_original","frozen_observation","retained_row","observe_receipt"))]
files["HELPER-ORIGINALS-READBACK.json"]=json.dumps(out,indent=2)+"\n"
(p/"HELPER-PUBLIC-FILES.json").write_text(json.dumps(files))
print(json.dumps(files))
