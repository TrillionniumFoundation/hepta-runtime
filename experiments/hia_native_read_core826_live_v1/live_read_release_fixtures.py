"""Synthetic release/Actions records plus exact reviewed workflow text. Never an execution authority."""
import copy,io,json,struct,zipfile
from pathlib import Path
import live_read_protocol as p
import live_read_capture as capture
import live_read_release_gate as gate
def zip_members(members):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w",compression=zipfile.ZIP_DEFLATED) as out:
        for name,raw in sorted(members.items()):out.writestr(name,raw)
    return buf.getvalue()
def fixture(source_root,business_core=None,source_overrides=None):
    root=Path(source_root)
    mapping={"builder":"scripts/hia_release_bundle.py","release_workflow":".github/workflows/release.yml",
             "ci_workflow":".github/workflows/ci.yml","start_test":"src/mcp/runtime/hia_native_read_sources_tests.rs",
             "manager_test":"src/mcp/runtime/hia_release_terminal_profile_tests.rs",
             "success_contract":"src/mcp/runtime/hia_native_read_success_contract.rs"}
    material={key:(root/(key+".txt")).read_bytes() for key in mapping}
    if source_overrides is not None:
        p.require(type(source_overrides) is dict and set(source_overrides)<={"builder","release_workflow"}
          and all(type(raw) is bytes for raw in source_overrides.values()),"closed synthetic source overrides")
        material.update(source_overrides)
    material["cargo_lock"]=b"# synthetic-only source control\n"
    core=copy.deepcopy(business_core) if business_core is not None else {
       "commit":"c"*40,"tree":capture.tree_hash([
          {"path":"fixture","mode":"100644","blob":capture.git_blob(b"fixture"),"bytes":7}]),
       "files":[{"path":"fixture","mode":"100644","git_blob":capture.git_blob(b"fixture"),**p.pin(b"fixture")} ]}
    pair={"schema":"hepta.runtime.release-pair.v1","profile":"linux-x86_64-core-runtime.v1",
       "core":{"repository":"TrillionniumFoundation/Hepta","commit":core["commit"],"tree":core["tree"]},
       "runtime":{"repository":gate.REPOSITORY,"revision":"workflow-source"},"build":gate.BUILD,
       "qualification":{"cold_seconds":180,"cold_cleanup_seconds":3,"language_native_assertions":10,
         "mcp_provider_flags":["--selfhost-object-producer","--selfhost-scalar-shared-producer",
           "--selfhost-scalar-shared-execution","--selfhost-scalar-leaf-execution"]}}
    material["pair_contract"]=p.wire(pair,True)
    mapping.update(cargo_lock="Cargo.lock",pair_contract="deploy/contracts/hia-release-pair.json")
    rows=[]
    for key,path in mapping.items():
        raw=material[key];rows.append({"path":path,"mode":"100644","git_blob":capture.git_blob(raw),**p.pin(raw)})
    # Full source-data fixture only: the catalog row is never materialized as a source checkout.
    rows.append({"path":"src/mcp/hia_tool_catalog.json","mode":"100644","git_blob":"b"*40,
                 "bytes":451842,"sha256":p.CATALOG})
    normalized=[{"path":r["path"],"mode":r["mode"],"blob":r["git_blob"],"bytes":r["bytes"]} for r in rows]
    commit="a"*40
    source={"schema":gate.SCHEMA+".source","profile":pair["profile"],"contract":p.pin(material["pair_contract"]),
      "sources":{"runtime":{"commit":commit,"tree":capture.tree_hash(normalized),"files":rows},
       "hepta":core},
      "catalog":{"bytes":451842,"sha256":p.CATALOG}}
    elf=bytearray(64);elf[:6]=b"\x7fELF\x02\x01";elf[18:20]=b"\x3e\0"
    bins={"hepta-runtime":bytes(elf),"hepta-runtime-jobctl":bytes(elf)+b"fixture-only"}
    before=p.wire(source,True)
    build={"schema":gate.SCHEMA+".build","source_before":p.pin(before),"source":source,
      "workflow":{"repository":gate.REPOSITORY,"runtime_commit":commit,"run_id":"101","run_attempt":"1"},
      "build":copy.deepcopy(gate.BUILD),"files":{k:{**p.pin(v),"mode":"0755"} for k,v in bins.items()},
      "cargo_output_observations":{k:{"path":"target/release/"+k,**p.pin(v),"mode":"0755",
          "observed_links":2,"device":7,"inode":9+i,"capture":"stable-readonly-descriptor","private_copy_links":1}
          for i,(k,v) in enumerate(bins.items())},"rustc_version":"rustc 1.95.0 (synthetic)",
      "cargo_version":"cargo 1.95.0 (synthetic)","cargo_lock":p.pin(material["cargo_lock"]),"whole_release_qualified":False,
      "jobctl_argument_refusal":{"scope":"extra argument refused before privileged control","timeout_seconds":5,
       "binary":p.pin(bins["hepta-runtime-jobctl"]),"returncode":1,"stdout":p.pin(b""),
       "stderr":p.pin(b"jobctl: control requires exact no-argument sudo capability\n")}}
    members={**bins,"source-before.json":before,"build.json":p.wire(build,True)}
    material["archive"]=zip_members(members)
    artifact={"id":201,"name":"hia-release-build-"+commit+"-101-1","size_in_bytes":len(material["archive"]),
       "digest":"sha256:"+p.sha(material["archive"]),"workflow_run":{"id":101,"head_sha":commit}}
    material["artifact"]=p.wire(artifact)
    def workflow(number,path):
        return {"id":number,"run_attempt":1,"head_sha":commit,"path":path,"event":"workflow_dispatch",
                "repository":{"full_name":gate.REPOSITORY}}
    def job(number,name,steps):
        start,end="2026-12-21T00:00:00Z","2026-12-21T00:00:10Z"
        return {"id":number+1000,"run_id":number,"run_attempt":1,"name":name,"head_sha":commit,
         "status":"completed","conclusion":"success","started_at":start,"completed_at":end,
         "steps":[{"name":name,"number":index,"status":"completed","conclusion":"success","started_at":start,"completed_at":end} for index,name in enumerate(steps,1)]}
    material["release_run"]=p.wire(workflow(101,".github/workflows/release.yml"))
    material["ci_run"]=p.wire(workflow(102,".github/workflows/ci.yml"))
    material["release_job"]=p.wire(job(101,"verify-release",(
       "Capture every tracked Runtime and Core byte before build","Original isolated Runtime release tests",
       "Locked default-profile Linux Runtime and root-helper build","Bind both actual binaries to the unchanged complete source",
       "Transfer the source-bound binaries for actual qualification")))
    material["ci_job"]=p.wire(job(102,"Rust exact-head validation",(
       "Verify checked-out source identity","Test in isolated processes","Test without remote filesystem in isolated processes")))
    material["release_log"]=b"cargo +1.95.0 build --locked --release\npython3 -I -B scripts/hia_release_bundle.py record-build\n"
    text="SOURCE_HEAD_SHA="+commit+"\n"
    for feature in ("all-features","no-default-features"):
        text+="##[group]Run umask 022\ncargo nextest run --locked --all-targets --"+feature+" \\\n --test-threads 1 --retries 0 --no-fail-fast\n##[endgroup]\n"
        text+="".join("PASS [0.001s] fixture::"+test+"\n" for test in p.GOLDEN_NAMES)
        text+="Summary [0.010s] 2 tests run: 2 passed\n"
    material["ci_log"]=text.encode()
    return material
def edit_build(material,change):
    members=gate.archive_members(material["archive"]);build=p.decode(members["build.json"])
    change(build);members["build.json"]=p.wire(build,True);material["archive"]=zip_members(members)
    artifact=p.decode(material["artifact"]);artifact.update(size_in_bytes=len(material["archive"]),
      digest="sha256:"+p.sha(material["archive"]))
    material["artifact"]=p.wire(artifact)
