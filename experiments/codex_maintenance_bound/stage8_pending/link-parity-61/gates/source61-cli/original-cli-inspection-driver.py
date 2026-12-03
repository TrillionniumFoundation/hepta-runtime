import argparse,hashlib,importlib.util,json,pathlib,sys,time
root=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada")
base=root/"codex-bound-public-44918-v1";stage=base/"stage8-frozen-maintenance-tools-v1"
script=stage/"inspection-reader-v2-controls-v1/hia_maintenance_cli_inspect.py"
require=lambda value,message: None if value else (_ for _ in ()).throw(ValueError(message))
def captured(path,expected):
    raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==expected,"frozen observer/source/build evidence changed: "+str(path))
    return raw
captured(script,"bb86177823fb9aeb493c95f0cb6999c29e1d5e3912df0ef4dc45a54207340a62")
build_raw=captured(stage/"original-cli-image-source61-build-v2/REPORT.json","daa062ebcbf97cf392f8391e048e58b01365c91617b8bc2bd04658aa4e0fb48e")
build=json.loads(build_raw)
require(build["status"]=="PASS_ACTUAL_SOURCE61_CLI_IMAGE_BUILT_REAL_INSPECTION_PENDING" and build["source_before_after_equal"] is True,"actual same-source CLI build did not pass")
require(build["source_before_sha256"]==build["source_after_sha256"]=="ad45591b8ec7b7171bb24b71c5e9e7ad11b0cd8ded113fa6b0c195d29ca2dd70","complete source61 changed")
require(build["image"]["sha256"]=="767653e919167322984784e46807e91938ab3911c5507976749fb8832404945a" and build["image"]["bytes"]==1105279744,"actual CLI image changed")
require(build["model_requests"]==build["input_count_requests"]==0,"build has unexpected provider activity")
receipt=stage/"complete-source-binding-61-v1/verified-source/report.json"
captured(receipt,"197fac1a2c3a21adb260965fe6c75863792cc1f33419da02dd6279b3a78f0c3f")
spec=importlib.util.spec_from_file_location("source61_namespace_v2_cli_inspector",script)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
args=argparse.Namespace(
 tools=root/"author-v11/tools",registration=root/"registration-v2/registration.json",
 cli=stage/"original-cli-image-source61-build-v2/codex-maintenance-inspect",
 expected_cli_sha256="767653e919167322984784e46807e91938ab3911c5507976749fb8832404945a",
 source_receipt=receipt,expected_source_receipt_sha256="197fac1a2c3a21adb260965fe6c75863792cc1f33419da02dd6279b3a78f0c3f",
 runtime_commit="e8bbda7af856cfaa6923f2bbf7e9a596531a806b",
 native_evaluator=root/"native/hia-ndu-evaluator",native_build_receipt=root/"native/hia-ndu-evaluator-build.json",
 native_source=pathlib.Path("/home/qian-qi/HeptaRuntimeTasks/hia-common-p0-20261202-2c4ada-desktop/hepta-complete"),
 output=stage/"original-cli-inspection-source61-v1")
started=time.monotonic_ns()
f=m.freeze(args)
print(json.dumps({"phase":"frozen_source61_namespace_v2_inspection_only","elapsed_ns":time.monotonic_ns()-started,"result":f}),flush=True)
r=m.inspect(argparse.Namespace(authority=pathlib.Path(f["authority"]),expected_authority_sha256=f["authority_sha256"],task_index=0,arm="ordinary"))
print(json.dumps({"phase":"actual_source61_original_cli_request_inspection","elapsed_ns":time.monotonic_ns()-started,"result":r}),flush=True)
raise SystemExit(0 if r["status"]=="CAPTURED_NO_MODEL" else 1)
