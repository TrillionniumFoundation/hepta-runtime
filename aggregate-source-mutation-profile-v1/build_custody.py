from pathlib import Path
import base64,gzip,hashlib,json,ast
ROOT=Path("/tmp/aggregate-epoch-custody-v1")
SOURCE=Path("/workspace/scratch/a0c846c577cc/runtime-aggregate-mutation-profile-v1")
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def save(name,value):
 raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
 path=ROOT/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw);return pin(raw)
packets={}
for version in ("v1","v2","v3"):
 base=ROOT/version
 original=json.loads((base/"whole-zip-carrier.json").read_bytes())
 values={str(p.relative_to(base/"raw")):{"pin":pin(p.read_bytes()),"text":p.read_text()} for p in sorted((base/"raw").rglob("*")) if p.is_file()}
 report=json.loads((base/"readback.json").read_bytes())
 packets[version]=save(version+"/complete-original-packet.json",
  {"schema":"hia.aggregate-original-source-control-complete-packet.v1","original_zip":original,"all_members":values,"independent_complete_readback":report})
raw=Path("/tmp/aggregate-all-request-raw.json").read_bytes()
rawobj=json.loads(raw)
actualcontroller=Path("/tmp/hia-aggregate-local-source-v3-controller.py").read_bytes()
expected=rawobj["local_v3"]["controller_expected"]["content"].encode()
assert actualcontroller==expected+b"\n"
rawobj["local_v3"]["actual_controller"]={"pin":pin(actualcontroller),"text":actualcontroller.decode(),"difference_from_expected":"one terminal LF from local file writer; actual complete author preserved"}
actualinput=Path("/tmp/hia-aggregate-local-source-v3-input.json").read_bytes()
assert json.loads(actualinput)==rawobj["local_v3"]["source"]
rawobj["local_v3"]["actual_stdin"]={"pin":pin(actualinput),"text":actualinput.decode()}
raw=(json.dumps(rawobj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
compressed=gzip.compress(raw,mtime=0)
assert gzip.decompress(compressed)==raw
carrier=save("complete-source-requests.json.gz.base64.json",
 {"schema":"hia.lossless-complete-source-control-requests.v1","encoding":"gzip+base64","original":pin(raw),"gzip":pin(compressed),"base64":base64.b64encode(compressed).decode()})
root=SOURCE/"candidate"
products={}
for path in sorted(root.rglob("*")):
 if path.is_file() and path.name in {"hia_native_aggregate_mutation_profile.py","test_hia_native_aggregate_mutation_profile.py","hia_native_observer_pipeline.py","hia_current_native_ci.py","hia_native_collector_workflow.py","hia-current-native-integration.yml","hia-current-native-original-runtime.yml"}:
  products[str(path.relative_to(root))]=pin(path.read_bytes())
assert len(products)==7
review={"schema":"hia.aggregate-seven-product-source-handoff.v1",
 "source_only":True,"original_native_aggregate_rerun":False,"old_aggregate_failure_preserved":True,
 "product_parent_dispatcher":{"git_blob":"efb5d1207b36ef24cd3619157d71d3a981acb443","bytes":35067},
 "original_unchanged_control_process_budgets":[180,180,180],
 "original_business_domains_executed_in_source_controls":False,
 "source_controls":[{"version":v,"complete_packet":p} for v,p in packets.items()],
 "complete_source_requests":carrier,"products":products,
 "ordinary_product_fixture_inputs":json.loads((SOURCE/"current-product-fixture-comparison.json").read_bytes()),
 "workflow_changes":json.loads((SOURCE/"workflow-exact-edits.json").read_bytes()),
 "dispatcher_changes":json.loads((SOURCE/"dispatcher-exact-edits.json").read_bytes()),
 "helper_v3_to_v4":json.loads((SOURCE/"helper-v3-to-v4-exact-edits.json").read_bytes()),
 "tests_v2_to_v3":json.loads((SOURCE/"tests-v2-to-v3-exact-edits.json").read_bytes()),
 "current_installed_original_outputs_changed":False,
 "stage_receipts_admitted_in_actual_complete_collect_before_success_publication":True,
 "unchanged_original_selection_verify_and_check_input_pins":True,
 "mtime_ctime_only_after_declared_actual_success":True,
 "all_other_source_identity_fields_and_source_bytes_preserved":True,
 "stdout":{"owned_regular_file":True,"complete_original_byte_publication_only_after_all_contexts_and_final_guards":True,
 "full_failure_streams_retained":True,"explicit_bound_bytes":67108864,"unknown_writer_refused_not_truncated_as_complete":True}}
handoff=save("complete-source-handoff.json",review)
print(json.dumps({"packets":packets,"requests":carrier,"handoff":handoff,"products":products},sort_keys=True))
