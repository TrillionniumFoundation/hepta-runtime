"""Root owner for the frozen one-attempt Q147 run; exact source and timeout bytes."""
from pathlib import Path
import hashlib,json,os,signal,subprocess,time
ROOT=Path(__file__).resolve().parent
SOURCE=Path("/workspace/scratch/51771058d29e/pending_sources/wsp_observable_q147_one_lp_20261215_5177_v1/source_v2")
REQ="{\"schema\":\"fixed-witness-Q147-one-attempt-request-v2\",\"status\":\"FROZEN_PENDING_ROOT_DISPATCH\",\"request_id\":\"wsp-observable-q147-one-lp-local-20261215-5177-v2\",\"dispatch_authorized\":false,\"source_directory\":\"/workspace/scratch/51771058d29e/pending_sources/wsp_observable_q147_one_lp_20261215_5177_v1/source_v2\",\"source_seal\":{\"bytes\":3236,\"sha256\":\"f6943966b1210d3d96eb1892e4a51976b3d126438acf4649077f58f236d3b685\"},\"inner_argv\":[\"/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3.12\",\"/workspace/scratch/51771058d29e/pending_sources/wsp_observable_q147_one_lp_20261215_5177_v1/source_v2/run_once.py\",\"--source-seal-sha256\",\"f6943966b1210d3d96eb1892e4a51976b3d126438acf4649077f58f236d3b685\",\"--request-id\",\"wsp-observable-q147-one-lp-local-20261215-5177-v2\"],\"cwd\":\"/workspace/scratch/51771058d29e/pending_sources/wsp_observable_q147_one_lp_20261215_5177_v1/source_v2\",\"outer_argv\":[\"/usr/bin/timeout\",\"--signal=TERM\",\"--kill-after=5s\",\"175s\",\"/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3.12\",\"/workspace/scratch/51771058d29e/pending_sources/wsp_observable_q147_one_lp_20261215_5177_v1/source_v2/run_once.py\",\"--source-seal-sha256\",\"f6943966b1210d3d96eb1892e4a51976b3d126438acf4649077f58f236d3b685\",\"--request-id\",\"wsp-observable-q147-one-lp-local-20261215-5177-v2\"],\"outer_program\":{\"path\":\"/usr/bin/timeout\",\"bytes\":47984,\"sha256\":\"6ca1891dfc0b05d7680770c2884c0391b92467c7bb6500a5c84677e6481739f1\"},\"outer_hard_deadline_seconds\":180,\"scientific_limits\":{\"CPU_count\":1,\"address_space_bytes\":1073741824,\"CPU_seconds\":120,\"inner_wall_seconds\":150,\"outer_hard_seconds\":180,\"minimum_free_disk_bytes\":268435456,\"maximum_rows\":75330,\"columns\":148,\"maximum_sparse_entries\":7457670,\"maximum_exact_parent_products\":2169504,\"maximum_exact_candidate_products\":2169504,\"maximum_exact_dual_H_products\":100352,\"maximum_same_H_comparison_rows\":15065,\"maximum_candidate_encodings\":1,\"maximum_Actor_forwards\":0,\"total_output_bytes\":16777216,\"logical_row_table_bytes\":33554432,\"science_CPU_soft_seconds\":110},\"output_directory\":\"/dev/shm/wsp_5177_q147_fixed_witness_v2/run_v1\",\"source_profile\":\"EXECUTION_PROFILE.json\",\"required_before_any_dispatch\":[\"Root source review/publication and the unique dispatch GO. Existing user authorization already covers offline research; no renewed user permission is requested.\",\"Root creates /dev/shm/wsp_5177_q147_fixed_witness_v2; run_v1 remains absent until execution.\",\"At least256MiB free output space; exact restored input/source/profile pins match.\",\"Required outer timeout binary matches its pin; original stdout/stderr and exit status preserved. Unknown means inspect only that original request.\"],\"remote_request_sent\":false,\"new_numerics\":0,\"retry_policy\":\"No second execution or fallback. Unknown means observe the original owner and preserve partial outputs.\",\"future_candidate_forward_included\":false,\"IO_amendment_applied\":true,\"predecessor_request_never_dispatched\":true}"
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def save(name,value):
 with (ROOT/name).open("x") as f:json.dump(value,f,sort_keys=True,indent=2);f.write("\n")
request=json.loads(REQ)
assert pin((SOURCE/"SOURCE_SEAL.json").read_bytes())==request["source_seal"]
outer=request["outer_program"];assert pin(Path(outer["path"]).read_bytes())=={k:outer[k] for k in ("bytes","sha256")}
profile=json.loads((SOURCE/"EXECUTION_PROFILE.json").read_bytes())
assert pin(Path(profile["python_executable"]).read_bytes())==profile["python_elf"]
for row in profile["native_files"]:
 assert pin(Path(row["path"]).read_bytes())=={k:row[k] for k in ("bytes","sha256")}
assert not Path(request["output_directory"]).exists()
save("CLAIM.json",{"request_id":request["request_id"],"single_execution":True,"utc_epoch_ns":str(time.time_ns()),"request_sha256":hashlib.sha256((SOURCE/"REQUEST_TEMPLATE.json").read_bytes()).hexdigest()})
env=dict(os.environ)
for k in ("PYTHONPATH","PYTHONHOME","PYTHONSTARTUP","PYTHONINSPECT"):env.pop(k,None)
env["PYTHONDONTWRITEBYTECODE"]="1"
start=time.monotonic();proc=None;outcome={}
try:
 with (ROOT/"stdout.bin").open("xb") as stdout,(ROOT/"stderr.bin").open("xb") as stderr:
  proc=subprocess.Popen(request["outer_argv"],cwd=request["cwd"],env=env,stdout=stdout,stderr=stderr,start_new_session=True)
  save("CHILD.json",{"pid":proc.pid,"process_group":proc.pid,"argv":request["outer_argv"]})
  try:rc=proc.wait(timeout=185)
  except subprocess.TimeoutExpired:
   os.killpg(proc.pid,signal.SIGKILL);rc=proc.wait();outcome["owner_emergency_group_kill"]=True
  outcome["returncode"]=rc
except BaseException as exc:
 outcome["owner_error"]={"type":type(exc).__name__,"message":str(exc)}
 if proc is not None and proc.poll() is None:
  os.killpg(proc.pid,signal.SIGKILL);outcome["returncode"]=proc.wait()
finally:
 outcome.update({"request_id":request["request_id"],"wall_seconds":time.monotonic()-start,"child_reaped":proc is not None and proc.poll() is not None,"unique_attempt":True,"end_utc_epoch_ns":str(time.time_ns())})
 outcome["output_files"]={name:pin((ROOT/name).read_bytes()) for name in ("stdout.bin","stderr.bin") if (ROOT/name).is_file()}
 save("OWNER_RESULT.json",outcome)
 print(json.dumps(outcome,sort_keys=True))
