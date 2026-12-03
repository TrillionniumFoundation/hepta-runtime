"""Re-run exactly three original evidence suites and record their complete source identity effects."""
import hashlib,importlib.util,json,os,pathlib,sys,time,traceback
base=pathlib.Path(os.environ["RUNNER_TEMP"]);runtime=pathlib.Path(os.environ["GITHUB_WORKSPACE"])/"runtime";source=base/"hia-historical-public58";actual=base/"hia-runtime-native";out=base/"view-original-source-link-replay";out.mkdir(mode=0o700)
def load(path,label):
    spec=importlib.util.spec_from_file_location(label,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
sys.path.insert(0,str(runtime/".github/scripts"));fs=load(runtime/".github/scripts/hia_native_filesystem_hex_profile.py","original_filesystem_identity_reader")
sys.path.insert(0,str(source/"scripts"));q=load(source/"scripts/qualify_hia_runtime_native.py","original_qualifier_for_source_link_replay")
if q.ROOT!=source:raise ValueError("original qualifier root differs")
names=("test_view_search_native_evidence.py","test_view_regex_search_native_evidence.py","test_view_regex_search_public_evidence.py")
fields=("st_dev","st_ino","st_mode","st_uid","st_nlink","st_size","st_mtime_ns","st_ctime_ns")
source_before=fs.preparation.snapshot(source)
transport=load(runtime/".github/scripts/hia_native_prepare_transport.py","original_complete_source_transport_reader")
packed=transport.read_pack(base/"hia-native-prepared-source"/transport.PACK)
complete_source_before=transport.tree_inventory(source)
if len(packed["qualification"]["files"])!=13395 or complete_source_before!=packed["qualification"]:
    raise ValueError("whole original transported source differs")
def in_original_selected_domain(name):
    parts=pathlib.PurePosixPath(name).parts
    if len(parts)==1:return name in fs.preparation.ROOT_FILES
    return parts[0] in fs.preparation.DIRECTORIES and "__pycache__" not in parts and pathlib.PurePosixPath(name).suffix!=".pyc"
expected_selected={name:row for name,row in packed["qualification"]["files"].items() if in_original_selected_domain(name)}
if source_before!=expected_selected:raise ValueError("original filesystem selected source domain differs from complete source pack")
print("ORIGINAL_SOURCE_DOMAINS "+json.dumps({"whole_transport_files":len(complete_source_before["files"]),"original_filesystem_selected_files":len(source_before),"selected_is_exact_original_domain":True}),flush=True)
original_report=json.loads((actual/"result.json").read_bytes())
original_checks=original_report["checks"]
invocation={}
for name in names:
    matches=[row for row in original_checks if row.get("name")==name]
    expected=[sys.executable,"-I","-B",str(source/"tests/hia_native"/name)]
    observed=matches[0].get("command") if len(matches)==1 else None
    print("ORIGINAL_SOURCE_LINK_ARGV "+json.dumps({"name":name,"original_matches":len(matches),"original_command":observed,"replay_command":expected,"exact_equal":observed==expected},sort_keys=True),flush=True)
    if len(matches)!=1 or observed!=expected:
        raise ValueError("original fixture complete argv differs before any suite execution: "+name)
    invocation[name]=expected
env=q.qualification_env()
env.update({key:str(actual) for key in ("HIA_VIEW_SEARCH_QUALIFICATION_OUTPUT","HIA_VIEW_REGEX_SEARCH_QUALIFICATION_OUTPUT","HIA_VIEW_REGEX_SEARCH_PUBLIC_QUALIFICATION_OUTPUT")})
env["PYTHONDONTWRITEBYTECODE"]="1"
report={"schema":"hepta.runtime.original-view-source-link-causal-replay.v3","status":"HOLD","phase":"original_evidence_only","checks":[],"suites":[],"source_files":len(source_before),"new_hia_or_rust_execution":False,"whole_original_view_qualified":False,"original_failed_view_reclassified":False}
started=time.monotonic()
for name in names:
    before=fs._identities(source,source_before)
    path=source/"tests/hia_native"/name;raw=path.read_bytes()
    previous=(actual/(name+".stdout")).read_bytes()
    original_summary=json.loads(previous)
    actual_sha=hashlib.sha256(raw).hexdigest()
    if original_summary["test_sha256"]!=actual_sha:raise ValueError("actual executed original test bytes differ")
    error=None
    try:
        q.record_check(out,report,name=name,command=invocation[name],timeout=180,env=env,report_path=out/"checks.json",record_identity=True)
    except BaseException as failure:
        error=type(failure).__name__+": "+str(failure)
    after=fs._identities(source,source_before);logical=fs.preparation.snapshot(source)
    changes=[]
    for relative in sorted(before):
        if before[relative]!=after[relative]:
            changes.append({"path":relative,"changed_fields":[fields[i] for i in range(len(fields)) if before[relative][i]!=after[relative][i]],"before":before[relative],"after":after[relative]})
    check=report["checks"][-1] if report["checks"] else {}
    stdout=(out/(name+".stdout")).read_bytes() if (out/(name+".stdout")).exists() else b""
    stderr=(out/(name+".stderr")).read_bytes() if (out/(name+".stderr")).exists() else b""
    if error is not None:
        print("ORIGINAL_SOURCE_LINK_FAILURE_STDERR "+json.dumps({"name":name,"bytes":len(stderr),"sha256":hashlib.sha256(stderr).hexdigest(),"text":stderr.decode("utf-8",errors="strict")},sort_keys=True),flush=True)
    whole_transport_unchanged=transport.tree_inventory(source)==complete_source_before
    same=logical==source_before and whole_transport_unchanged
    full=out/(name+".source-identities.json")
    full.write_text(json.dumps({"before":before,"after":after},sort_keys=True)+"\n")
    record={"name":name,"test_bytes":len(raw),"test_sha256":actual_sha,"original_recorded_test_sha256":original_summary["test_sha256"],"original_stdout_sha256":hashlib.sha256(previous).hexdigest(),"replay_stdout_sha256":hashlib.sha256(stdout).hexdigest(),"complete_stdout_equals_original":stdout==previous,"exit_code":check.get("exit_code"),"timed_out":check.get("timed_out"),"budget_seconds":check.get("timeout_seconds"),"error":error,"complete_source_bytes_and_modes_unchanged":same,"whole_transport_files":len(complete_source_before["files"]),"whole_transport_bytes_modes_and_namespace_unchanged":whole_transport_unchanged,"identity_changes":changes,"full_identity_inventory":{"path":full.name,"bytes":full.stat().st_size,"sha256":hashlib.sha256(full.read_bytes()).hexdigest()}}
    report["suites"].append(record)
    (out/"report.json").write_text(json.dumps(report,sort_keys=True)+"\n")
    print("ORIGINAL_SOURCE_LINK_SUITE "+json.dumps(record,sort_keys=True),flush=True)
if len(report["suites"])==len(names) and all(row["complete_stdout_equals_original"] and row["error"] is None and row["exit_code"]==0 and row["timed_out"] is False and row["budget_seconds"]==180 and row["complete_source_bytes_and_modes_unchanged"] and row["identity_changes"] and all(change["changed_fields"]==["st_ctime_ns"] for change in row["identity_changes"]) for row in report["suites"]):
    report["status"]="ORIGINAL_FIXTURE_CTIME_EFFECT_REPRODUCED"
report["elapsed_seconds"]=time.monotonic()-started
(out/"report.json").write_text(json.dumps(report,sort_keys=True)+"\n")
print("ORIGINAL_SOURCE_LINK_FINAL "+json.dumps({"status":report["status"],"suites":len(report["suites"]),"elapsed_seconds":report["elapsed_seconds"],"whole_original_view_qualified":False},sort_keys=True),flush=True)
raise SystemExit(0 if report["status"]=="ORIGINAL_FIXTURE_CTIME_EFFECT_REPRODUCED" else 1)
