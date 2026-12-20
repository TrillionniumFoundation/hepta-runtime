"""Byte-only preparation for the one original-key schema continuation."""
from pathlib import Path
from fractions import Fraction as F
import ast,copy,difflib,hashlib,json,os,shlex,struct,zipfile
ROOT=Path(__file__).resolve().parent
OLD=ROOT.parent/"belief_saved2288_preparation_v1"
WORKSPACE=Path("/workspace/scratch/601614ff46a5")
OLD_RUN=Path("/tmp/wsp601614-b49-saved2288-native-belief-only-20261220-v1")
OLD_DURABLE=ROOT.parent/"b49_saved2288_execution_claim_v1"
KEY="wsp601614-b49-saved2288-native-belief-only-20261220-v1"
PINS={
 "native_belief_saved.py":"1ed7cdf15ccfb351107a11c2e65fb663db9cb6093256b5bb2c55ec8b0dd455cd",
 "binding_integrity.py":"5a7f625b8d3fa3322c1e7e66234a7989c370487e77d8dd16bbd2a6d38321c3ce",
 "io_support.py":"5d0fa5342ee20e04feefdc7343128314e0524554b299a6e5aa91dee9b0881d98",
 "launch_belief_saved_once.py":"b7220c866ae0a1fa7908c6d9413a810ae858e233f18c3e772a3ac14ef2511d00",
}
def sha(b):return hashlib.sha256(b).hexdigest()
def dump(v):return (json.dumps(v,ensure_ascii=False,sort_keys=True,indent=2)+"\n").encode()
def write(path,b):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    assert path.read_bytes()==b
def pin(path):
    path=Path(path);assert path.is_absolute() and path.resolve()==path and not path.is_symlink()
    b=path.read_bytes()
    return {"path":str(path),"bytes":len(b),"sha256":sha(b)}
def replace(s,a,b,count=1):
    assert s.count(a)==count,(a,s.count(a),count)
    return s.replace(a,b)
def main():
    assert ROOT.name=="belief_saved2288_continuation_preparation_v2"
    assert not (OLD_RUN/"continuation_v2").exists() and not (OLD_DURABLE/"continuation_v2").exists()
    old_protocol=(OLD/"PROTOCOL_FROZEN.json").read_bytes()
    assert sha(old_protocol)=="8814abd88492e92089c4f896e5fbf0fa622fe4f053612bdd7148eb7a7fbac26b"
    p=copy.deepcopy(json.loads(old_protocol));assert p["execution_key"]==KEY
    for group in ("driver_files","retained_files","input_files"):
        for x in p[group]:assert pin(x["path"])==x
    for x in p["host_files"].values():
        actual=pin(x["path"]);assert all(actual[k]==x[k] for k in actual)
        if "nlink" in x:assert Path(x["path"]).stat().st_nlink==x["nlink"]==1
    worker=json.loads((OLD_RUN/"worker/RESULT.json").read_bytes())
    launch=json.loads((OLD_RUN/"LAUNCH_RESULT.json").read_bytes())
    assert all(type(v) is int and v==0 for v in worker["counters"].values())
    assert launch["worker_counters"]==worker["counters"] and launch["child_returncode"]==1
    assert sha((OLD_RUN/"worker/RESULT.json").read_bytes())=="0cdd2aee54ac38e9dd54edbc31946ff1e44e90ed381b4203e9adc741cf9f1c17"
    assert sha((OLD_RUN/"LAUNCH_RESULT.json").read_bytes())=="2eff7387e193a24573ae63c0a310fda11fa157933003e7128c9e7299c34d2b76"
    write(ROOT/"PREPARATION_CLAIM.json",dump({"schema":"hepta.b49-saved2288-continuation-source-claim.v2",
        "execution_key":KEY,"native_calls":0,"reference_calls":0,"prior_child_processes":1,
        "scope":"only byte/source preparation; no scientific dispatch"}))
    original={}
    for name,digest in PINS.items():
        b=(OLD/name).read_bytes();assert sha(b)==digest;original[name]=b.decode("utf-8")
    generated=dict(original)
    generated["binding_integrity.py"]=replace(original["binding_integrity.py"],
        "    rows=parse(raw)\n    need(type(rows) is list and len(rows)==N,\"complete 2288 ordered identities\")",
        "    document=parse(raw)\n"
        "    need(type(document) is dict and set(document)=={\"domain_codes\",\"rows\"}\n"
        "         and document[\"domain_codes\"]=={\"0\":\"design161\",\"1\":\"fresh128\"},\"original identity envelope\")\n"
        "    rows=document[\"rows\"]\n"
        "    need(type(rows) is list and len(rows)==N,\"complete 2288 ordered identities\")")
    remaining_output=(8<<20)-worker["output_bytes_before_terminal"]-len((OLD_RUN/"worker/RESULT.json").read_bytes())
    assert remaining_output==8384712
    s=replace(original["native_belief_saved.py"],
        "TOTAL_OUTPUT_CAP=8<<20;TERMINAL_RESERVE=262144;OUTPUT_BYTES=0",
        "TOTAL_OUTPUT_CAP=8384712;TERMINAL_RESERVE=262144;OUTPUT_BYTES=0")
    s=replace(s,'resource.getrlimit(resource.RLIMIT_CPU)==(30,30)','resource.getrlimit(resource.RLIMIT_CPU)==(29,29)')
    s=replace(s,'"CPU30/AS512MiB"','"remaining CPU29/AS512MiB"')
    generated["native_belief_saved.py"]=s
    s=original["launch_belief_saved_once.py"]
    s=replace(s,"from binding_integrity import check_closure",
        "from binding_integrity import check_closure\nfrom predecessor_integrity import check_predecessor")
    s=replace(s,'    durable = ROOT.parent / "b49_saved2288_execution_claim_v1"',
        '    preliminary_raw = stable_read(protocol_path, 131072)\n'
        '    need(sha(preliminary_raw) == protocol_sha256, "frozen continuation protocol SHA")\n'
        '    preliminary = parse(preliminary_raw)\n'
        '    predecessor = check_predecessor(preliminary)\n'
        '    need(str(output) == preliminary["execution_root"], "same-key continuation output")\n'
        '    durable = ROOT.parent / "b49_saved2288_execution_claim_v1" / "continuation_v2"')
    s=replace(s,'        "restart_policy": "no second execution if temporary artifacts disappear",',
        '        "restart_policy": "no second continuation if temporary artifacts disappear",\n'
        '        "predecessor": predecessor,')
    s=replace(s,"resource.setrlimit(resource.RLIMIT_CPU, (10, 30))","resource.setrlimit(resource.RLIMIT_CPU, (9, 29))")
    s=replace(s,"resource.setrlimit(resource.RLIMIT_CPU, (30, 30))","resource.setrlimit(resource.RLIMIT_CPU, (29, 29))")
    s=replace(s,"resource.setrlimit(resource.RLIMIT_CPU, (10, 10))","resource.setrlimit(resource.RLIMIT_CPU, (9, 9))")
    s=replace(s,"signal.alarm(45)","signal.alarm(44)")
    s=replace(s,'sample["sampled_CPU_seconds"] >= 30','sample["sampled_CPU_seconds"] >= 29')
    s=replace(s,"now - fork_at >= 45","now - fork_at >= 44")
    s=replace(s,"now - fork_at >= 50","now - fork_at >= 49")
    s=replace(s,"max(cpu_values) <= 30","max(cpu_values) <= 29")
    s=replace(s,"group_wall <= 45","group_wall <= 44")
    s=replace(s,'            result["immutable_inputs_verified_after_terminal"] = True',
        '            result["immutable_inputs_verified_after_terminal"] = True\n'
        '            result["predecessor_after_terminal"] = check_predecessor(p)\n'
        '            result["same_key_prior_native_calls"] = 0\n'
        '            result["same_key_prior_reference_calls"] = 0')
    for a,b in [("<= 30 s","<= 29 s"),('"55s"','"54s"'),("threshold_30s","threshold_29s"),
                ("deadline_45s","deadline_44s"),("within_30s","within_29s"),
                ("30s worker CPU","29s remaining worker CPU"),("30s sampled threshold","29s remaining sampled threshold"),
                ("both <=30s","both <=29s"),("45s from unique fork","44s from unique fork"),
                ("10s own hard CPU","9s remaining own hard CPU"),("55s SIGKILL","54s SIGKILL")]:
        assert a in s,a;s=s.replace(a,b)
    generated["launch_belief_saved_once.py"]=s
    diff=[]
    for name,s in generated.items():
        ast.parse(s,filename=name);write(ROOT/name,s.encode())
        diff.extend(difflib.unified_diff(original[name].splitlines(True),s.splitlines(True),
                                       fromfile="v1/"+name,tofile="v2/"+name))
    write(ROOT/"V1_TO_V2_SOURCE.diff","".join(diff).encode())
    # Complete actual JSON envelope and all ordered rows, with no head/reference imports.
    raw=Path(p["data"]["IDENTITIES"]["path"]).read_bytes();document=json.loads(raw)
    assert type(document) is dict and set(document)=={"domain_codes","rows"}
    assert document["domain_codes"]=={"0":"design161","1":"fresh128"}
    rows=document["rows"];assert type(rows) is list and len(rows)==2288
    counts={"design161":0,"fresh128":0};policies=set();worlds=set()
    common={"domain","global_state","state","world_index"}
    for i,row in enumerate(rows):
        domain="design161" if i<1387 else "fresh128"
        fields=common if i<1387 else common|{"source_policy","world"}
        assert type(row) is dict and set(row)==fields and row["domain"]==domain
        assert all(type(row[k]) is int and row[k]>=0 for k in ("global_state","state","world_index"))
        if i>=1387:
            world=row["world"]
            assert row["source_policy"] in {"BP4","COMPLETE_CK_V1","FORCED_WAIT_V3","SQ"}
            assert isinstance(world,str) and len(world)==6 and world[:4] in ("iid_","ood_")
            assert world[4:].isascii() and world[4:].isdigit() and 0<=int(world[4:])<=63
            policies.add(row["source_policy"]);worlds.add(world)
        counts[domain]+=1
    schema_result={"schema":"hepta.existing-row-envelope-static-inspection.v1","passed":True,
        "original_file":p["data"]["IDENTITIES"],"root_keys":sorted(document),
        "domain_codes":document["domain_codes"],"rows":len(rows),"domain_rows":counts,
        "exact_all_rows_domain_schema_checked":True,"inner_four_six_field_rule_unchanged":True,
        "source_policies":sorted(policies),"observed_world_count":len(worlds),"no_rows_reordered":True,
        "native_reference_head_model_calls":0}
    write(ROOT/"IDENTITY_SCHEMA_STATIC_CHECK.json",dump(schema_result))
    prefix=[]
    for root in (OLD_RUN,OLD_DURABLE):
        for q in sorted(root.rglob("*")):
            if q.is_file():prefix.append(pin(q))
    assert len(prefix)==13
    spent={"wait4_CPU_seconds":str(launch["wait4_usage"]["CPU_seconds"]),
        "worker_CPU_seconds":str(worker["own_CPU_seconds"]),
        "group_wall_seconds":str(launch["child_group_wall_seconds"]),
        "launcher_own_CPU_seconds":str(launch["launcher_own_usage"]["CPU_seconds"]),
        "launcher_wall_seconds":str(launch["launcher_total_wall_seconds"]),
        "tool_wall_seconds":str(json.loads((OLD/"first_attempt_failure_v1/TOOL_DISPATCH_RESULT.json").read_text())["wall_time_seconds"]),
        "worker_output_bytes":3896}
    assert F(spent["wait4_CPU_seconds"])+29<30 and F(spent["group_wall_seconds"])+44<45
    assert F(spent["launcher_own_CPU_seconds"])+9<10 and F(spent["tool_wall_seconds"])+54<55
    p["preparation_root"]=str(ROOT);p["execution_root"]=str(OLD_RUN/"continuation_v2")
    p["durable_claim_root"]=str(OLD_DURABLE/"continuation_v2")
    p["worker_CPU_seconds"]=29;p["group_wall_seconds"]=44;p["outer_seconds"]=54;p["launcher_CPU_seconds"]=9
    p["output_aggregate_cap_bytes"]=remaining_output
    p["output_debit_scope"]="original 556B worker claim plus3340B worker RESULT; supervisor receipts are separate"
    p["predecessor"]={"scientific_key":KEY,"original_protocol_sha256":sha(old_protocol),
        "original_runtime_root":str(OLD_RUN),"original_durable_root":str(OLD_DURABLE),"prefix_files":prefix,
        "tool_receipt":pin(OLD/"first_attempt_failure_v1/TOOL_DISPATCH_RESULT.json"),
        "spent":spent,"all_prior_target_reference_ELF_calls":0,
        "original_outer_observation_scope":"tool wall includes transport/wait observation; used conservatively only for remaining integer outer cap"}
    old_drivers=p["driver_files"]
    for q in ROOT.glob("*.py"):ast.parse(q.read_text(),filename=str(q))
    driver_names=["native_belief_saved.py","binding_integrity.py","io_support.py","launch_belief_saved_once.py",
                  "predecessor_integrity.py","prepare_continuation_once.py","METHOD_FOR_REVIEW_ZH.md","V1_TO_V2_SOURCE.diff"]
    p["driver_files"]=[pin(ROOT/n) for n in driver_names]
    seen={x["path"] for group in ("driver_files","retained_files","input_files") for x in p[group]}
    def retain(x):
        if x["path"] not in seen:p["retained_files"].append(x);seen.add(x["path"])
    for x in old_drivers:retain(x)
    for x in prefix:retain(x)
    for q in [OLD/"PROTOCOL_FROZEN.json",OLD/"REQUEST_FROZEN.json",OLD/"ROOT_SOURCE_REVIEW_V1.json",
              OLD/"PREPARATION_LIBRARY_RETENTION.json",
              OLD/"first_attempt_failure_v1/TOOL_DISPATCH_RESULT.json",
              OLD/"first_attempt_failure_v1/FAILURE_RECEIPT.json",
              OLD/"first_attempt_failure_v1/LIBRARY_RETENTION.json",
              ROOT/"IDENTITY_SCHEMA_STATIC_CHECK.json",ROOT/"PREPARATION_CLAIM.json"]:
        retain(pin(q))
    p["complete_pin_count"]=sum(len(p[k]) for k in ("driver_files","retained_files","input_files"))+len(p["host_files"])
    p["source_preparation_failed_attempts"]=1
    p["scientific_key_process_attempts_before_continuation"]=1
    p["new_scientific_executions_so_far"]=0
    p["continuation_before_dispatch_native_reference_calls"]=0
    write(ROOT/"PROTOCOL_FROZEN.json",dump(p));protocol=pin(ROOT/"PROTOCOL_FROZEN.json")
    argv=[p["host_files"]["timeout"]["path"],"--signal=KILL","54s",p["host_files"]["python"]["path"],
          "-I","-S",str(ROOT/"launch_belief_saved_once.py"),str(ROOT/"PROTOCOL_FROZEN.json"),
          protocol["sha256"],p["execution_root"]]
    request={"schema":"hepta.b49-saved2288-continuation-exact-request.v2","tool":"exec_command",
        "execution_key":KEY,"protocol_sha256":protocol["sha256"],"argv":argv,"cmd":shlex.join(argv),
        "approval_required_before_dispatch":True,"prior_attempts":1,"prior_native_reference_calls":0,
        "new_continuation_executions_so_far":0}
    write(ROOT/"REQUEST_FROZEN.json",dump(request))
    assert not Path(p["execution_root"]).exists() and not Path(p["durable_claim_root"]).exists()
    ready={"schema":"hepta.b49-saved2288-continuation-source-ready.v2","status":"SOURCE_ONLY",
        "execution_key":KEY,"prior_process_attempts":1,"prior_native_reference_ELF_calls":0,
        "continuation_executions":0,"remaining_target_calls":4,"remaining_reference_rows_each":4576,
        "identity_schema_all2288_statically_checked":True,"prior_prefix_files":13,
        "protocol":protocol,"request":pin(ROOT/"REQUEST_FROZEN.json"),
        "complete_pin_count":p["complete_pin_count"],
        "limits":{"worker_CPU_seconds":29,"group_wall_seconds":44,"outer_seconds":54,"launcher_CPU_seconds":9},
        "original_spent":spent,"original_data_headers_wires_ELFs_references_unchanged":True}
    write(ROOT/"READY_FOR_ROOT_REVIEW.json",dump(ready))
    files={}
    host_paths={x["path"] for x in p["host_files"].values()}
    def member(path):
        q=Path(path)
        if q.is_relative_to(WORKSPACE):return "workspace/"+q.relative_to(WORKSPACE).as_posix()
        assert q.is_relative_to(OLD_RUN);return "original_runtime/"+q.relative_to(OLD_RUN).as_posix()
    for group in ("driver_files","retained_files","input_files"):
        for x in p[group]:
            b=Path(x["path"]).read_bytes();assert len(b)==x["bytes"] and sha(b)==x["sha256"]
            name=member(x["path"]);assert name not in files;files[name]=b
    for name in ("PROTOCOL_FROZEN.json","REQUEST_FROZEN.json","READY_FOR_ROOT_REVIEW.json"):
        path=ROOT/name;files[member(path)]=path.read_bytes()
    manifest={"schema":"hepta.b49-saved2288-continuation-full-source-archive.v2","host_files_pinned_not_copied":p["host_files"],
        "files":[{"path":name,"bytes":len(b),"sha256":sha(b)} for name,b in sorted(files.items())],
        "native_reference_compiler_model_calls":0}
    archive=Path("/tmp/Hepta_Belief49_Native_Saved2288_Continuation_Preparation_20261220_v2.private.zip")
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name,b in sorted(files.items()):z.writestr(name,b)
        z.writestr("MANIFEST.json",dump(manifest))
    with zipfile.ZipFile(archive) as z:
        assert len(z.infolist())==len(files)+1
        for x in manifest["files"]:
            b=z.read(x["path"]);assert len(b)==x["bytes"] and sha(b)==x["sha256"]
    ar={"path":str(archive),"bytes":archive.stat().st_size,"sha256":sha(archive.read_bytes()),
        "members":len(files)+1,"all_member_bytes_verified":True,"new_native_reference_compiler_model_calls":0}
    write(ROOT/"PREPARATION_ARCHIVE_RECEIPT.json",dump(ar))
    print(json.dumps({"ready":ready,"archive":ar},sort_keys=True))
if __name__=="__main__":main()

