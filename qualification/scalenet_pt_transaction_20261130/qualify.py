# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Eleven necessary new/changed root controls, using actual files, processes and MCP."""
import hashlib,json,os,pathlib,resource,signal,subprocess,time
root=pathlib.Path.cwd();out=pathlib.Path(os.environ["RUNNER_TEMP"])/"scalenet-transaction"
head=subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()
if head!=os.environ["EXPECTED_SOURCE"] or subprocess.check_output(["git","diff","--name-only"],text=True).strip():
 raise RuntimeError("exact formatted source required")
targets=[
 "mcp::weight_artifact::cohort::scalenet_trial::tests::scalenet_pt_real_roundtrip_preserves_original_and_false_authority",
 "mcp::weight_artifact::cohort::scalenet_trial::tests::scalenet_pt_sigkill_cold_inverse_full_quota_foreign_owner_and_ack_replay",
 "mcp::weight_artifact::cohort::scalenet_trial::tests::scalenet_pt_corrupted_candidate_still_restores_authenticated_original",
 "mcp::weight_artifact::cohort::scalenet_trial::tests::scalenet_pt_missing_reserved_original_remains_unknown_without_republishing",
 "mcp::weight_artifact::cohort::scalenet_trial::tests::scalenet_pt_response_cancellation_retains_effect_fence_and_inverse",
 "mcp::rea_model::session::weight::scalenet_trial::tests::scalenet_pt_wire_never_accepts_plan_proof_or_owner_authority",
 "mcp::rea_model::session::weight::scalenet_trial::tests::scalenet_pt_capsule_requires_exact_f32_shape_and_complete_two_extents",
 "mcp::rea_model::session::weight::scalenet_trial::tests::scalenet_pt_retained_session_owner_policy_and_source_sha_are_independent",
 "mcp::rea_model::session::weight::scalenet_trial::tests::scalenet_pt_actual_mcp_preserves_owner_and_frozen_effect_fence",
 "mcp::rea_model::session::weight::tests::session_request_schema_preserves_all_nine_closed_object_branches",
 "mcp::rea_model::session::weight::tests::session_request_wire_keeps_f32_and_all_eight_fixed_profiles_disjoint"
]
before_build=resource.getrusage(resource.RUSAGE_CHILDREN);build_start=time.monotonic()
build=subprocess.run(["cargo","test","--locked","--no-default-features","--lib","--no-run","--message-format=json"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
(out/"build.stdout").write_bytes(build.stdout);(out/"build.stderr").write_bytes(build.stderr)
after_build=resource.getrusage(resource.RUSAGE_CHILDREN)
build_cost=dict(wall_seconds=time.monotonic()-build_start,waited_cpu_seconds=after_build.ru_utime+after_build.ru_stime-before_build.ru_utime-before_build.ru_stime,exit_code=build.returncode)
(out/"BUILD_COST.json").write_text(json.dumps(build_cost,sort_keys=True)+"\n")
if build.returncode:
 for line in build.stdout.splitlines():
  row=json.loads(line)
  if row.get("reason")=="compiler-message" and row["message"]["level"]=="error":
   print("SCALENET_COMPILER_DIAGNOSTIC "+json.dumps(row["message"],ensure_ascii=True))
 print(build.stderr.decode(),end="");raise SystemExit(build.returncode)
executables=[]
for line in build.stdout.splitlines():
 row=json.loads(line)
 if row.get("reason")=="compiler-artifact" and row.get("profile",{}).get("test") and row.get("executable"):
  executables.append(row["executable"])
if len(executables)!=1:raise RuntimeError("one exact root test executable")
exe=pathlib.Path(executables[0]);exe_sha=hashlib.file_digest(exe.open("rb"),"sha256").hexdigest()
records=[];all_pass=True
for index,target in enumerate(targets):
 before=resource.getrusage(resource.RUSAGE_CHILDREN);start=time.monotonic();timed_out=False
 p=subprocess.Popen([str(exe),"--exact",target,"--nocapture","--test-threads=1"],
  stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
 try:
  stdout,stderr=p.communicate(timeout=45)
 except subprocess.TimeoutExpired as error:
  timed_out=True
  (out/(str(index)+".timeout.stdout")).write_bytes(error.stdout or b"")
  (out/(str(index)+".timeout.stderr")).write_bytes(error.stderr or b"")
  try:os.killpg(p.pid,signal.SIGKILL)
  except ProcessLookupError:pass
  stdout,stderr=p.communicate(timeout=15)
 after=resource.getrusage(resource.RUSAGE_CHILDREN)
 for suffix,raw in [("stdout",stdout),("stderr",stderr)]:(out/(str(index)+"."+suffix)).write_bytes(raw)
 print(stdout.decode(errors="replace"),end="");print(stderr.decode(errors="replace"),end="")
 passed=not timed_out and p.returncode==0 and b"1 passed; 0 failed" in stdout
 row=dict(target=target,passed=passed,exit_code=p.returncode,timed_out=timed_out,
  wall_seconds=time.monotonic()-start,waited_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
  stdout_sha256=hashlib.sha256(stdout).hexdigest(),stderr_sha256=hashlib.sha256(stderr).hexdigest())
 records.append(row);all_pass=all_pass and passed
 if not passed:break
result=dict(schema="hepta.scalenet.owned-pt.controls.v1",source_commit=head,
 executable_bytes=exe.stat().st_size,executable_sha256=exe_sha,controls=records,
 all_controls_pass=all_pass and len(records)==11,new_controls=9,changed_compatibility_controls=2,
 build_cost=build_cost,original_checkpoint_calls=0,model_forwards=0,gradient_calls=0,
 manufactured_real_ownership_and_crash_controls=True,original_pt_admission_qualified=False,
 scientific_quality_qualified=False)
(out/"TESTS.json").write_text(json.dumps(result,sort_keys=True)+"\n")
print("SCALENET_RETAINED_TESTS "+json.dumps(result,sort_keys=True))
if not result["all_controls_pass"]:raise SystemExit(1)
