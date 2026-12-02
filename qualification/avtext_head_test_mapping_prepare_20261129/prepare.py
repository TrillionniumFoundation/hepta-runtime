#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Refresh one actually changed test-source row through the normal canonical module."""
import hashlib, importlib.util, json, os, subprocess, sys, time
from pathlib import Path
BASE="b4d10ceeb10274eaf86c45ddeb4e1faa3d7a4b87"
TEST="src/mcp/rea_model_session_weight_tests.rs"
MAP="docs/rea-native/compatibility/REA_6_8_0_CAPABILITY_MAP.json"
LEDGER="docs/rea-native/compatibility/REA_6_8_0_LEDGER.json"
SCRIPT="qualification/avtext_head_test_mapping_prepare_20261129/prepare.py"
WORKFLOW=".github/workflows/avtext-head-test-mapping-prepare.yml"
BEGAN=time.monotonic()
def need(x,m):
    if not x: raise RuntimeError(m)
def sha(x): return hashlib.sha256(x).hexdigest()
def put(p,b):
    with p.open("xb") as f: f.write(b); f.flush(); os.fsync(f.fileno())
def enc(x): return (json.dumps(x,indent=2,ensure_ascii=False,allow_nan=False)+"\n").encode()
root=Path(__file__).resolve().parents[2]
out=Path(os.environ["PREPARATION_OUTPUT"]).resolve()
need(not out.exists() and not out.is_relative_to(root),"fresh external artifact path")
out.mkdir(parents=True)
processes=[]
def run(argv,label,timeout=45):
    start=time.monotonic()
    r=subprocess.run(argv,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=False)
    put(out/(label+".stdout"),r.stdout);put(out/(label+".stderr"),r.stderr)
    info={"argv":argv,"exit_code":r.returncode,"wall_seconds":time.monotonic()-start,
          "stdout_bytes":len(r.stdout),"stdout_sha256":sha(r.stdout),"stderr_bytes":len(r.stderr),"stderr_sha256":sha(r.stderr)}
    put(out/(label+"_PROCESS.json"),enc(info));processes.append(info)
    need(r.returncode==0,label+" failed")
    return r.stdout
def git(*args): return run(["git","-c","core.preloadIndex=false",*args],"git_"+str(len(processes))).decode().strip()
head=git("rev-parse","HEAD")
need(head==os.environ["EXPECTED_PREPARATION_COMMIT"] and git("rev-parse","HEAD^")==BASE,"exact preparation parent")
need(sorted(git("diff","--name-only",BASE,head).splitlines())==sorted([SCRIPT,WORKFLOW]),"only preparation sources may differ")
need(git("status","--porcelain","--untracked-files=all")=="","clean original source checkout")
pins={MAP:(169074,"79de61d4f7b53f1d27e202970c07e748663436db833b9d214bb6433a794d379f"),
      LEDGER:(814513,"9efaee28ae5ed0f5fc3375c59c2e9277f3d17d529a4246b7fa2be7f4c3a6d99b"),
      TEST:(37819,"e2d2c4bf1ff83e17e831a98543b9dd027b7994e4b6c4d96c5dfa125d674397cc"),
      "scripts/rea_compatibility_ledger.py":(35925,"3e6ccb06e7a41f39e7a5ce1d27adff62e37fc3302ee585f514de350d7113478a")}
for path,(size,digest) in pins.items():
    b=(root/path).read_bytes();need(len(b)==size and sha(b)==digest,"frozen source pin "+path)
run(["rustup","run","1.95.0","rustfmt","--version"],"RUSTFMT_VERSION")
run(["rustup","run","1.95.0","rustfmt","--edition","2021","--check",TEST],"RUSTFMT_CHECK")
module_spec=importlib.util.spec_from_file_location("canonical_rea",root/"scripts/rea_compatibility_ledger.py")
module=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(module)
old=module.read_json(root/LEDGER);mapping=module.read_json(root/MAP)
inputs=module.read_json(root/module.INPUTS_PATH);environment=module.read_json(root/module.ENVIRONMENT_PATH)
new=module.assemble_ledger(root,module.published_pin(root,inputs),inputs,mapping,environment,module.snapshot_rows(old["tools"]))
before={x["path"]:x for x in old["runtime"]["source_files"]}
after={x["path"]:x for x in new["runtime"]["source_files"]}
need(before.keys()==after.keys(),"source inventory paths changed")
changed=[p for p in before if before[p]!=after[p]]
need(changed==[TEST],"only one known test-source identity may change")
for key in old:
    if key!="runtime": need(old[key]==new[key],"unrelated ledger field changed: "+key)
for key in old["runtime"]:
    if key not in ("source_files","source_manifest_sha256"):
        need(old["runtime"][key]==new["runtime"][key],"unrelated runtime projection changed")
need(new["summary"]["published_tools"]==229 and new["summary"]["qualified_tools"]==0,"qualification scope changed")
module.write_json(root/LEDGER,new)
stdout=run([sys.executable,"-B","scripts/rea_compatibility_ledger.py","check-mapping"],"CHECK_MAPPING",60)
observed=json.loads(stdout)
need(observed["mapping_check"]=="PASS" and observed["raw_reference_authenticity"]=="NOT_REVERIFIED","normal CLI scope")
need(sha((root/MAP).read_bytes())==pins[MAP][1],"map changed")
diff=run(["git","diff","--",LEDGER],"COMPLETE_LEDGER_DIFF")
run(["git","diff","--check","--",LEDGER],"DIFF_CHECK")
raw=(root/LEDGER).read_bytes();put(out/Path(LEDGER).name,raw)
receipt={"schema":"hepta.avtext-head.single-test-ledger-refresh.v1","status":"PASS_NORMAL_CANONICAL_CLI_AND_RUSTFMT",
"source_base":BASE,"preparation_commit":head,"run_id":os.environ["GITHUB_RUN_ID"],"run_attempt":os.environ["GITHUB_RUN_ATTEMPT"],
"changed_source":{"before":before[TEST],"after":after[TEST]},"source_manifest_before":old["runtime"]["source_manifest_sha256"],
"source_manifest_after":new["runtime"]["source_manifest_sha256"],"old_229_rows_identical":True,"map_unchanged":True,
"qualified_tools":0,"raw_reference_authenticity":"NOT_REVERIFIED","output":{"path":LEDGER,"bytes":len(raw),"sha256":sha(raw)},
"processes":processes,"python":sys.version,"compilations":0,"tests":0,"model_forwards":0,"wall_seconds":time.monotonic()-BEGAN}
put(out/"RESULT.json",enc(receipt))
manifest={"files":[{"path":p.name,"bytes":p.stat().st_size,"sha256":sha(p.read_bytes())} for p in sorted(out.iterdir())]}
put(out/"ARTIFACT_MANIFEST.json",enc(manifest))
print(json.dumps({"status":receipt["status"],"output":receipt["output"],"format_exit":0,"canonical_cli_exit":0,
                  "source_changes":1,"old_229_rows_identical":True,"map_unchanged":True,"qualified_tools":0,"model_forwards":0},sort_keys=True))
