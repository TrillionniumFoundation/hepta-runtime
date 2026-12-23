"""Read original release artifacts and exact-head CI evidence; never impersonate GHA."""
import datetime,io,re,shlex,stat,zipfile
import live_read_capture as capture
import live_read_protocol as p
SCHEMA="hepta.core-runtime.private-release.v3"
REPOSITORY="TrillionniumFoundation/hepta-runtime"
BINARIES=("hepta-runtime","hepta-runtime-jobctl")
BUILD={"command":["cargo","+1.95.0","build","--locked","--release"],"features":"default",
       "pending_view_profile":"reference","build_contract_profile":"default","binaries":list(BINARIES)}
SOURCE_PINS={
 "scripts/hia_release_bundle.py":"38a74980e0730fb46404a07bf8dc741a9dc870a5e3a73ffa3599c67c8d15dde9",
 ".github/workflows/release.yml":"d9af1d364f53ec538b074b4465a979060ebda5283a42a3234b6e7821698e3ae7",
 ".github/workflows/ci.yml":"ecf36d8566c3b8933c495b92734028db1eb244c217db23c9136b539cd892795c",
 "src/mcp/runtime/hia_native_read_sources_tests.rs":"c9359329677f241c4a21e4e38944abda8a65ee2015b256e89f7a9e356d589e50",
 "src/mcp/runtime/hia_release_terminal_profile_tests.rs":"23605b12f0f1b5c8ad8a435676ea38b69d29bdf7cd4c293014d062a1cb8a8068",
 "src/mcp/runtime/hia_native_read_success_contract.rs":"7fdab399b002d275ba2d2ec7431c20a3af78f26af03422f2b491e01f4ea20c78"}
# Reviewed as complete source sets. Never mix a builder from one release
# contract with the other workflow, even if every individual digest is known.
OPERATOR_SOURCE_PINS={**SOURCE_PINS,
 "scripts/hia_release_bundle.py":"5830ffe1c9518c8858f7f87f855dde32c8d44e2d340681ef58ff7e80caf302ad",
 ".github/workflows/release.yml":"1ed1aa07ce302986517a57fefe48e512013ad10f6a7bac1f3c270f9fe8c327bb"}
SELECTED_SOURCE_PINS={'.github/workflows/ci.yml': 'ae68957047cfabd0fee82e958ae129b0efc4ac9c2facf831feb2f034a6fde6ad',
 '.github/workflows/release.yml': 'fac3224d8956fafffc040138f4e47ac3e14e5193231f0e6134b598859631a26f',
 'scripts/hia_release_bundle.py': '5830ffe1c9518c8858f7f87f855dde32c8d44e2d340681ef58ff7e80caf302ad',
 'src/mcp/runtime/hia_native_read_sources_tests.rs': '49e24ad330dd8c6ebade6e3b32b1edf343c6de82cca6ec375780001ce9434c25',
 'src/mcp/runtime/hia_native_read_success_contract.rs': '7fdab399b002d275ba2d2ec7431c20a3af78f26af03422f2b491e01f4ea20c78',
 'src/mcp/runtime/hia_release_terminal_profile_tests.rs': '23605b12f0f1b5c8ad8a435676ea38b69d29bdf7cd4c293014d062a1cb8a8068'}
REVIEWED_SOURCE_SETS=(SOURCE_PINS,OPERATOR_SOURCE_PINS,SELECTED_SOURCE_PINS)
def iso(value):
    p.require(type(value) is str,"original UTC timestamp required")
    parsed=datetime.datetime.fromisoformat(value.replace("Z","+00:00"))
    p.require(parsed.tzinfo is not None,"original timezone required")
    return parsed.timestamp()
def successful_job(job,run,name,path,commit,seconds,steps):
    p.require(run.get("repository",{}).get("full_name")==REPOSITORY
      and run.get("head_sha")==commit and run.get("path")==path
      and type(run.get("id")) is int and run["id"]>0 and type(run.get("run_attempt")) is int and run["run_attempt"]>0,
      "original workflow source/run differs")
    p.require(job.get("name")==name and job.get("head_sha")==commit
      and job.get("run_id")==run["id"] and job.get("run_attempt")==run["run_attempt"]
      and job.get("status")=="completed" and job.get("conclusion")=="success"
      and type(job.get("id")) is int and job["id"]>0,"original exact job did not succeed")
    elapsed=iso(job["completed_at"])-iso(job["started_at"])
    p.require(0<=elapsed<=seconds,"original workflow job exceeded its budget")
    actual=job.get("steps")
    p.require(type(actual) is list and actual and all(type(row) is dict
      and type(row.get("name")) is str and bool(row["name"])
      and type(row.get("number")) is int and row["number"]>0 for row in actual),
      "closed original numbered steps")
    numbers=[row["number"] for row in actual]
    p.require(numbers==sorted(set(numbers)),"original step number duplicated or unordered")
    for step in steps:
        selected=[row for row in actual if row["name"]==step]
        p.require(len(selected)==1,"required original workflow step missing/duplicated: "+step)
        row=selected[0]
        p.require(type(row) is dict and row.get("status")=="completed" and row.get("conclusion")=="success"
          and iso(job["started_at"])<=iso(row["started_at"])<=iso(row["completed_at"])<=iso(job["completed_at"]),
          "required original workflow step incomplete: "+step)
    return {"run_id":run["id"],"run_attempt":run["run_attempt"],"job_id":job["id"],"elapsed_seconds":elapsed}
def log_text(raw):
    p.require(type(raw) is bytes and 0<len(raw)<=64<<20 and raw.endswith(b"\n"),
              "complete bounded original Actions log line required")
    text=raw.decode("utf-8")
    p.require("\0" not in text,"NUL in original log")
    text=re.sub(r"\x1b\[[0-9;]*[A-Za-z]","",text)
    return "\n".join(re.sub(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z\s?","",line)
                     for line in text.splitlines())
def exact_nextest_command(header,feature):
    # The group title can repeat the first command before Actions prints its body.
    # Metadata is display-only; the command body must be the two original lines.
    lines=[line.rstrip() for line in re.sub(r"\\\s*\n\s*"," ",header).splitlines() if line.strip()]
    metadata=next((i for i,line in enumerate(lines) if line.lstrip().startswith("shell: ")),len(lines))
    command=lines[:metadata]
    if metadata<len(lines):
        require_shell=lines[metadata].strip()
        p.require(require_shell=="shell: /usr/bin/bash -e {0}","original Actions shell differs")
        tail=lines[metadata+1:]
        p.require(not tail or (tail[0].strip()=="env:" and
          all(re.fullmatch(r"  +[A-Za-z_][A-Za-z_0-9]*: [^\r\n]*",line) for line in tail[1:])),
          "unexpected Actions command metadata")
    command=[line.strip() for line in command]
    if len(command)==3 and command[:2]==["umask 022","umask 022"]:command=command[1:]
    p.require(len(command)==2 and command[0]=="umask 022","original nextest command body differs")
    expected=["cargo","nextest","run","--locked","--all-targets","--"+feature,
              "--test-threads","1","--retries","0","--no-fail-fast"]
    try:argv=shlex.split(command[1],posix=True)
    except ValueError as error:raise p.Refusal("incomplete original nextest argv") from error
    p.require(argv==expected,"original unfiltered nextest argv differs")
    return argv
def complete_nextest_summary(body):
    summaries=re.findall(r"(?m)^\s*Summary[^\r\n]*$",body)
    p.require(len(summaries)==1,"one complete original nextest summary required")
    match=re.fullmatch(r"\s*Summary\s+\[[^]\r\n]+\]\s+([0-9]+) tests run:\s*([0-9]+) passed(?:,\s*([0-9]+) skipped)?\s*",summaries[0])
    p.require(match is not None,"original nextest summary has failure/cancellation or unknown outcome")
    total,passed=int(match[1]),int(match[2]);skipped=int(match[3] or "0")
    p.require(total==passed and passed>=len(p.GOLDEN_NAMES),"complete zero-failure original test inventory required")
    rows=re.findall(r"(?m)^\s*PASS\s+\[[^]\r\n]+\]\s+([^\r\n]+)$",body)
    p.require(len(rows)==passed and len(set(rows))==passed,"complete original PASS inventory differs from summary")
    p.require(re.search(r"(?m)^\s*(?:FAIL|TIMEOUT|CANCEL|CANCELLED|ABORT|EXECFAIL|LEAK|TRY\s+[0-9]+\s+(?:FAIL|TIMEOUT))\b",body) is None,
              "original failure/cancellation status cannot be hidden by a summary")
    return {"tests_run":total,"passed":passed,"skipped":skipped}

def actual_golden(log,commit):
    text=log_text(log)
    p.require(len(re.findall(r"(?m)^SOURCE_HEAD_SHA="+re.escape(commit)+r"\s*$",text))==1,
              "actual exact-head guard output absent/duplicated")
    groups=[]
    starts=list(re.finditer(r"(?m)^##\[group\]Run ",text))
    for i,match in enumerate(starts):
        block=text[match.end():starts[i+1].start() if i+1<len(starts) else len(text)]
        header,separator,output=block.partition("##[endgroup]")
        p.require(separator,"original Actions command group incomplete")
        if "cargo nextest run" in header:groups.append((header,output))
    evidence={}
    for feature in ("all-features","no-default-features"):
        selected=[(header,body) for header,body in groups if "--"+feature in header]
        p.require(len(selected)==1,"one complete original nextest feature invocation required")
        header,body=selected[0]
        argv=exact_nextest_command(header,feature)
        for name in p.GOLDEN_NAMES:
            found=[line for line in body.splitlines() if re.search(r"\bPASS\s+\[[^]]+\]",line)
                   and line.rstrip().endswith("::"+name)]
            p.require(len(found)==1,"actual original Rust golden missing/duplicated: "+name)
        summary=complete_nextest_summary(body)
        evidence[feature]={"body_sha256":p.sha(body.encode()),"goldens":list(p.GOLDEN_NAMES),
                          "argv":argv,"summary":summary}
    return evidence
def archive_members(raw):
    p.require(type(raw) is bytes and 0<len(raw)<=1<<30,"bounded complete original artifact required")
    expected={*BINARIES,"source-before.json","build.json"};result={}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos=archive.infolist()
        p.require(len(infos)==4 and {i.filename for i in infos}==expected,"exact original four artifact members required")
        for info in infos:
            p.require(not info.is_dir() and not stat.S_ISLNK(info.external_attr>>16)
              and not info.flag_bits&1 and 0<info.file_size<=(512<<20 if info.filename in BINARIES else 16<<20),
              "ordinary complete artifact member required")
            data=archive.read(info)
            p.require(len(data)==info.file_size,"complete artifact extent differs")
            result[info.filename]=data
    return result
def source_rows(source):
    p.require(type(source) is dict and re.fullmatch("[0-9a-f]{40}",source.get("commit",""))
              and re.fullmatch("[0-9a-f]{40}",source.get("tree","")),"immutable original source tuple required")
    files=source.get("files");p.require(type(files) is list and files,"complete original source inventory required")
    normalized=[]
    for row in files:
        p.require(set(row)=={"path","mode","git_blob","bytes","sha256"} and
          type(row["bytes"]) is int and 0<=row["bytes"]<=64<<20 and row["mode"] in ("100644","100755")
          and type(row["path"]) is str and all(v not in ("",".","..",".git") for v in row["path"].split("/"))
          and re.fullmatch("[0-9a-f]{40}",row["git_blob"]),"closed original tracked source row")
        p.digest(row["sha256"])
        normalized.append({"path":row["path"],"mode":row["mode"],"blob":row["git_blob"],"bytes":row["bytes"]})
    p.require(len({r["path"] for r in normalized})==len(normalized)
      and capture.tree_hash(normalized)==source["tree"],"complete source Git tree differs")
    return sorted(normalized,key=lambda row:row["path"])

def admit(material):
    return admit_for_catalog(material,p.CATALOG)

def admit_for_catalog(material,catalog):
    p.digest(catalog)
    required={"archive","artifact","release_run","release_job","release_log","ci_run","ci_job","ci_log",
              "builder","release_workflow","ci_workflow","cargo_lock","pair_contract",
              "start_test","manager_test","success_contract"}
    p.require(type(material) is dict and set(material)==required,"all original release/CI materials required")
    artifact=p.decode(material["artifact"]);members=archive_members(material["archive"])
    p.require(artifact.get("size_in_bytes")==len(material["archive"]) and artifact.get("digest")=="sha256:"+p.sha(material["archive"]),
              "original artifact API byte identity differs")
    build=p.decode(members["build.json"]);source=p.decode(members["source-before.json"])
    expected_build_fields={"schema","source_before","source","workflow","jobctl_argument_refusal","cargo_output_observations",
                         "build","files","rustc_version","cargo_version","cargo_lock","whole_release_qualified"}
    p.require(set(build)==expected_build_fields and build["schema"]==SCHEMA+".build"
      and build["source_before"]==p.pin(members["source-before.json"]) and build["source"]==source
      and source["schema"]==SCHEMA+".source" and set(source["sources"])=={"runtime","hepta"}
      and build["build"]==BUILD and build["whole_release_qualified"] is False,"original record-build schema/source/contract differs")
    runtime_source=source["sources"]["runtime"];core_source=source["sources"]["hepta"]
    rows=source_rows(runtime_source);source_rows(core_source)
    indexed={r["path"]:r for r in runtime_source["files"]};commit=runtime_source["commit"]
    path_to_material={"scripts/hia_release_bundle.py":"builder",".github/workflows/release.yml":"release_workflow",
       ".github/workflows/ci.yml":"ci_workflow","Cargo.lock":"cargo_lock","deploy/contracts/hia-release-pair.json":"pair_contract",
       "src/mcp/runtime/hia_native_read_sources_tests.rs":"start_test",
       "src/mcp/runtime/hia_release_terminal_profile_tests.rs":"manager_test",
       "src/mcp/runtime/hia_native_read_success_contract.rs":"success_contract"}
    observed_source_pins={}
    for path,key in path_to_material.items():
        p.check_pin(material[key],indexed[path])
        if path in SOURCE_PINS:observed_source_pins[path]=p.sha(material[key])
    p.require(any(observed_source_pins==pins for pins in REVIEWED_SOURCE_SETS),
              "unreviewed release/CI source adapter")
    p.require(build["cargo_lock"]==p.pin(material["cargo_lock"]) and source["contract"]==p.pin(material["pair_contract"]),
              "original source lock/pair differs")
    selected=p.decode(material["pair_contract"])
    p.require(set(selected)=={"schema","profile","core","runtime","build","qualification"}
      and selected["qualification"]=={"cold_seconds":180,"cold_cleanup_seconds":3,"language_native_assertions":10,
        "mcp_provider_flags":["--selfhost-object-producer","--selfhost-scalar-shared-producer",
          "--selfhost-scalar-shared-execution","--selfhost-scalar-leaf-execution"]}
      and selected["schema"]=="hepta.runtime.release-pair.v1"
      and selected["profile"]==source["profile"]=="linux-x86_64-core-runtime.v1"
      and selected["build"]==BUILD and selected["core"]=={"repository":"TrillionniumFoundation/Hepta",
        "commit":core_source["commit"],"tree":core_source["tree"]}
      and selected["runtime"]=={"repository":REPOSITORY,"revision":"workflow-source"},"original pair source/build selection differs")
    cat=indexed["src/mcp/hia_tool_catalog.json"]
    p.require(source["catalog"]=={k:cat[k] for k in ("bytes","sha256")} and cat["sha256"]==catalog,
              "current catalog source differs")
    p.require(build["rustc_version"].startswith("rustc 1.95.0 ") and build["cargo_version"].startswith("cargo 1.95.0 "),
              "original pinned toolchain differs")
    p.require(set(build["files"])==set(BINARIES) and set(build["cargo_output_observations"])==set(BINARIES),"both original ELF required")
    for name in BINARIES:
        raw=members[name];pin=build["files"][name];observation=build["cargo_output_observations"][name]
        p.require(raw[:6]==b"\x7fELF\x02\x01" and raw[18:20]==b"\x3e\0" and len(raw)>=64
          and pin=={**p.pin(raw),"mode":"0755"},"complete original ELF differs")
        p.require(set(observation)=={"path","bytes","sha256","mode","observed_links","device","inode","capture","private_copy_links"}
          and observation["path"]=="target/release/"+name and observation["capture"]=="stable-readonly-descriptor"
          and observation["private_copy_links"]==1 and observation["mode"]=="0755"
          and type(observation["observed_links"]) is int and observation["observed_links"]>=1
          and type(observation["device"]) is int and observation["device"]>=0
          and type(observation["inode"]) is int and observation["inode"]>0
          and {k:observation[k] for k in ("bytes","sha256","mode")}==pin,"original held Cargo/private copy relation differs")
    p.require(build["jobctl_argument_refusal"]=={"scope":"extra argument refused before privileged control","timeout_seconds":5,
       "binary":p.pin(members["hepta-runtime-jobctl"]),"returncode":1,"stdout":p.pin(b""),
       "stderr":p.pin(b"jobctl: control requires exact no-argument sudo capability\n")},"original closed jobctl refusal missing")
    release_run,release_job,ci_run,ci_job=(p.decode(material[k]) for k in ("release_run","release_job","ci_run","ci_job"))
    p.require(release_run.get("event")=="workflow_dispatch","explicit original private release invocation required")
    release=successful_job(release_job,release_run,"verify-release",".github/workflows/release.yml",commit,5400,(
      "Capture every tracked Runtime and Core byte before build","Original isolated Runtime release tests",
      "Locked default-profile Linux Runtime and root-helper build","Bind both actual binaries to the unchanged complete source",
      "Transfer the source-bound binaries for actual qualification"))
    workflow={"repository":REPOSITORY,"runtime_commit":commit,"run_id":str(release["run_id"]),"run_attempt":str(release["run_attempt"])}
    p.require(build["workflow"]==workflow
      and artifact["name"]=="hia-release-build-"+commit+"-"+workflow["run_id"]+"-"+workflow["run_attempt"]
      and artifact.get("workflow_run",{}).get("id")==release["run_id"]
      and artifact["workflow_run"].get("head_sha")==commit and type(artifact.get("id")) is int and artifact["id"]>0,
      "original artifact/run/attempt identity differs")
    text=log_text(material["release_log"])
    p.require("cargo +1.95.0 build --locked --release" in text and "scripts/hia_release_bundle.py record-build" in text,
              "original build command log missing")
    ci=successful_job(ci_job,ci_run,"Rust exact-head validation",".github/workflows/ci.yml",commit,9000,(
       "Verify checked-out source identity","Test in isolated processes","Test without remote filesystem in isolated processes"))
    goldens=actual_golden(material["ci_log"],commit)
    return {"schema":"hepta.native-read-release-artifact-admission.v1",
      "runtime_source":{"commit":commit,"tree":runtime_source["tree"],"files":len(rows),"bytes":sum(r["bytes"] for r in rows)},
      "build_pair_core":{"commit":core_source["commit"],"tree":core_source["tree"]},
      "source_rows":rows,"source_sha_rows":runtime_source["files"],
      "runtime_binary":p.pin(members["hepta-runtime"]),"jobctl_binary":p.pin(members["hepta-runtime-jobctl"]),
      "release_job":release,"exact_head_ci":ci,"artifact":{"id":artifact["id"],"name":artifact["name"],**p.pin(material["archive"])},
      "original_materials":{k:p.pin(v) for k,v in material.items()},"both_feature_digest_equality_golden":True,
      "actual_start_sha256":p.NATIVE_START,"goldens":goldens,"rust_start_bytes_exported":False,
      "release_binary_built":True,"whole_release_qualified":False,"live_qualified":False},members
