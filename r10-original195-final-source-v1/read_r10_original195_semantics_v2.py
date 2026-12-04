from pathlib import Path
import ast,hashlib,json,re,time
ROOT=Path("/tmp/hia-r10-integration-root-v1")
D=ROOT/"original195-complete-readback";F=D/"files"
EXPECTED=[("full-reader",42),("full-transport",16),("sparse-reader",42),("sparse-transport",16),("paged-integration",12),("current-ci",21),("workflow-inverse",12),("single-working",26),("regular-materializer",8)]
FIELDS={"st_dev","st_ino","st_mode","st_nlink","st_uid","st_gid","st_size","st_mtime_ns","st_ctime_ns"}
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def read(p):return p.read_bytes()
def doc(p):return json.loads(read(p))
state=doc(ROOT/"task-state.json");packet=doc(D/"complete-packet.json")
for name,row in packet["files"].items():assert pin(read(F/name))==row["pin"],name
r=doc(F/"actual/report.json");a=r["author_result"]
assert pin(read(F/"actual/report.json"))==state["original195"]["report"]
assert r["status"]=="PASS_ORIGINAL_195_SOURCE_CONTROLS" and r["all_195_passed"] is True
assert (r["product_commit"],r["product_tree"])==(state["functional"]["commit"],state["functional"]["tree"])
assert (r["source_F"],r["distribution_D"])==(state["source"]["commit"],state["delivery"]["commit"])
assert r["author_seconds"]==300 and r["original_module_seconds"]==60 and r["original_module_timeout_cleanup_seconds"]==3 and r["controller_terminal_wait_seconds"]==303
assert r["exit_code"]==0 and r["timed_out"] is False and r["original_author_process_group_absent"] is True
assert int(r["author_and_terminal_elapsed_ns"])<=300000000000
assert r["native_cold_owner_or_subreaper_receipt_claimed"] is False and r["native_or_rust_executed"] is False and r["installed_qualification"] is False
assert a==doc(F/"author/report.json")
assert a["status"]=="PASS" and a["tests_passed"]==195 and a["seconds"]<=300
assert a["observer_module_seconds"]==60 and a["observer_outer_seconds"]==300
assert a["rust_or_native_executed"] is False and a["production_activated"] is False and a["whole_reader_qualified"] is False
assert a["full_source_before"]==a["full_source_after"] and len(a["full_source_before"])==163
assert a["sparse_source_before"]==a["sparse_source_after"] and len(a["sparse_source_before"])==155
assert set(a["full_source_before"])-set(a["sparse_source_before"])==set(a["excluded_documentation"])
assert len(a["excluded_documentation"])==8
before,after=doc(F/"actual/sources-before.json"),doc(F/"actual/sources-after.json")
assert before==after and set(before)=={"base","product"} and len(before["base"])==150 and len(before["product"])==164
cb,ca=doc(F/"actual/controls-before.json"),doc(F/"actual/controls-after.json")
assert cb==ca and len(cb)==9
for group in [before["base"],before["product"],cb]:
 for name,row in group.items():
  assert set(row)=={"pin","stamp"} and set(row["stamp"])==FIELDS
  assert int(row["stamp"]["st_nlink"])==1 and int(row["stamp"]["st_mode"]) & 0o777==0o644
  assert int(row["stamp"]["st_size"])==row["pin"]["bytes"]
groups=[]
assert [(g["label"],g["expected_tests"]) for g in a["groups"]]==EXPECTED
for g,(label,count) in zip(a["groups"],EXPECTED):
 assert g["pass"] and g["exit_code"]==0 and not g["timed_out"] and g["seconds"]<=60
 out,err=read(F/"author"/(label+".stdout")),read(F/"author"/(label+".stderr"))
 assert pin(out)==g["stdout"] and pin(err)==g["stderr"]
 text=err.decode()
 observed=re.findall(r"^(test_[A-Za-z0-9_]+ \([^\r\n]+\)) \.\.\. ok$",text,re.M)
 assert observed==g["cases"] and len(observed)==len(set(observed))==g["actual_unique_ok"]==count
 assert re.findall(r"^Ran (\d+) tests? in [0-9.]+s$",text,re.M)==[str(count)] and text.rstrip().endswith("OK")
 assert not re.search(r"^.* \.\.\. (?:skipped|FAIL|ERROR|expected failure|unexpected success)",text,re.M)
 p=Path(g["argv"][3]);source=read(F/"executed-modules"/p.name)
 assert pin(source)==packet["source_inputs"][str(p)]["pin"]
 methods=[]
 for node in ast.parse(source).body:
  if isinstance(node,ast.ClassDef):
   for method in node.body:
    if isinstance(method,(ast.FunctionDef,ast.AsyncFunctionDef)) and method.name.startswith("test_"):
     methods.append((node.name,method.name))
 actual=[]
 for name in observed:
  match=re.fullmatch(r"(test_[A-Za-z0-9_]+) \(__main__\.([A-Za-z_][A-Za-z0-9_]*)\.(test_[A-Za-z0-9_]+)\)",name)
  assert match and match[1]==match[3],name
  actual.append((match[2],match[1]))
 assert actual==sorted(methods) and len(methods)==count,(label,len(methods))
 groups.append({"label":label,"tests":count,"complete_ids_in_original_execution_order":observed,"seconds":g["seconds"],"full_stdout":pin(out),"full_stderr":pin(err),"complete_executed_module":pin(source),"all_declared_methods_executed":True})
derived={}
for row in state["derived"]:
 raw=read(F/"source"/row["path"]);value=pin(raw)
 assert value=={k:row[k] for k in ("bytes","sha256","git_blob")}
 assert a["derived_pins"][row["path"]]==dict(value,mode=0o644)
 derived[row["path"]]=value
index=doc(F/"source/.github/scripts/hia_runtime_fusion_source_relation.json")
assert index["header"]["current_product_source_commit"]==state["functional"]["commit"] and index["header"]["current_product_source_tree"]==state["functional"]["tree"]
for k in ("current_product_qualified","current_workflow_qualified","historical_pass_relabelled","production_activated"):assert index["header"][k] is False
rows={}
page_rows=[]
for number in (0,1):
 name=f".github/scripts/hia_runtime_fusion_source_relation.pages/{number:04d}.json"
 raw=read(F/"source"/name);p=json.loads(raw)
 assert len(raw)<=1048576 and p["index"]==number and not set(rows).intersection(p["files"])
 rows.update(p["files"]);page_rows.append({"path":name,**pin(raw),"within_original_one_MiB":True})
assert len(rows)==144 and a["full_paths"]==144 and a["original_domain_paths"]==136
native_rows={v["path"]:v for v in a["input"]["native_comparison"]}
assert set(rows)==set(native_rows)
selected=0;missing=0
for name,row in rows.items():
 assert row["current"]==a["full_source_before"][name],name
 current={k:row["current"][k] for k in ("bytes","git_blob")}
 assert current=={k:native_rows[name][k] for k in current}
 if row["selected_by_original_historical_domain"]:
  selected+=1;missing+=row["native"] is None
 expected=native_rows[name]["native"]
 assert (row["native"] is None)==(expected is None)
 if expected is not None:
  assert {k:row["native"][k] for k in ("bytes","git_blob")}=={k:expected[k] for k in ("bytes","git_blob")}
 assert row["current"]["mode"]==420
assert (selected,missing)==(136,66)
assert len(a["unchanged_old_rows"])==109 and len(a["input"]["overlay"])==35
assert {x["path"] for x in a["input"]["overlay"]}==set(rows)-set(a["unchanged_old_rows"])
logical={**index["header"],"files":rows}
logical_raw=(json.dumps(logical,ensure_ascii=True,sort_keys=True,separators=(",", ":"),allow_nan=False)+"\n").encode("utf-8")
assert len(logical_raw)==a["logical_relation"]["bytes"] and hashlib.sha256(logical_raw).hexdigest()==a["logical_relation"]["sha256"]
inner=doc(F/"author/complete-packet.json")
for name,row in inner["derived"].items():assert pin(row["text"].encode())==derived[name]
for name,row in inner["files"].items():assert pin(row["text"].encode())==pin(read(F/"author"/name))
assert inner["report"]==a
first=doc(F/"preparation/first-original-controller-precheck-failure.json")
assert first["original_195_tests_started"] is False and first["terminal"]["exit_code"]==1 and first["terminal"]["output_complete"] is True
assert "AssertionError: .agents/release.md" in first["stderr"]
mode=doc(F/"preparation/mode-correction.json")
assert mode["before"]==mode["after"] and mode["first_sources_and_controls_all_nine_fields_unchanged"] and mode["first_original195_started"] is False
report={"schema":"hepta.runtime.r10.complete-original195-independent-readback.v1","status":"PASS_COMPLETE_ORIGINAL_195_RAW_STREAMS_AND_FINAL_DERIVED","functional":state["functional"],"source":state["source"],"delivery":state["delivery"],"tests":195,"groups":groups,"complete_raw_files":49,"input_source_files":314,"all_314_source_bytes_and_nine_fields_equal":True,"all_nine_control_bytes_and_nine_fields_equal":True,"full_tested_source_files":163,"sparse_tested_source_files":155,"both_tested_source_bytes_and_modes_equal":True,"derived":derived,"pages":page_rows,"relation":{"rows":144,"selected":136,"original_native_absent":66,"prior_unchanged":109,"overlay":35,"logical_pin":a["logical_relation"],"current_pins_bound_to_actual_tested_source":True,"native_pins_bound_to_original_complete_Git_input":True,"original_controller_executed_full_forward_and_inverse":a["complete_forward_and_inverse_checked"],"this_reader_reexecuted_native_or_tests":False},"original_budgets":{"author_seconds":300,"module_seconds":60,"cleanup_seconds":3},"author_and_terminal_elapsed_ns":r["author_and_terminal_elapsed_ns"],"original_controller_elapsed_ns":r["elapsed_ns"],"initial_precheck_failure_retained":True,"native_cold_owner_or_subreaper_claimed":False,"current_native_qualified":False,"installed_qualified":False,"whole_original_zip_independently_read":False}
b=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
with (D/"independent-original195-review.json").open("xb") as f:f.write(b)
print(json.dumps({"status":report["status"],"tests":195,"groups":len(groups),"derived":derived,"report":pin(b)},sort_keys=True))

