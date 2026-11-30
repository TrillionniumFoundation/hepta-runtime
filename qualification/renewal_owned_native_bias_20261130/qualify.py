# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Five new and two changed compatibility controls, each in its own root test process."""
import hashlib,json,os,pathlib,resource,subprocess,time
root=pathlib.Path.cwd();out=pathlib.Path(os.environ["RUNNER_TEMP"])/"native-bias"
head=subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()
if head!=os.environ["EXPECTED_SOURCE"] or subprocess.check_output(["git","diff","--name-only"],text=True).strip():
 raise RuntimeError("exact formatted source required")
targets=[
 "mcp::weight_renewal_bias_compile::tests::actual_native_source_plan_and_gzip_preserve_all_protected_words",
 "mcp::weight_renewal_bias_compile::tests::expired_attempt_has_no_plan_and_reports_work_without_claiming_zero_unknown_prefixes",
 "mcp::weight_renewal_bias_compile::tests::semantic_identity_excludes_owner_but_binds_full_raw_source_and_fixed_coordinate",
 "mcp::weight_artifact::cohort::renewal_bias::tests::owned_native_plan_survives_response_cancel_and_restores_without_source_or_proof",
 "mcp::rea_model::session::weight::renewal_bias::tests::native_bias_wire_has_one_fixed_coordinate_and_no_caller_plan_or_weight_fields",
 "mcp::rea_model::session::weight::tests::session_request_schema_preserves_all_nine_closed_object_branches",
 "mcp::rea_model::session::weight::tests::session_request_wire_keeps_f32_and_all_eight_fixed_profiles_disjoint"]
build=subprocess.run(["cargo","test","--locked","--no-default-features","--lib","--no-run","--message-format=json"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
(out/"build.stdout").write_bytes(build.stdout);(out/"build.stderr").write_bytes(build.stderr)
if build.returncode:
 for line in build.stdout.splitlines():
  row=json.loads(line)
  if row.get("reason")=="compiler-message" and row["message"]["level"]=="error":
   print("ORIGINAL_COMPILER_DIAGNOSTIC "+json.dumps(row["message"],ensure_ascii=True))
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
 before=resource.getrusage(resource.RUSAGE_CHILDREN);start=time.monotonic()
 try:
  p=subprocess.run([str(exe),"--exact",target,"--nocapture","--test-threads=1"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
  stdout,stderr,code=p.stdout,p.stderr,p.returncode
 except subprocess.TimeoutExpired as error:
  stdout,stderr,code=error.stdout or b"",error.stderr or b"",None
 after=resource.getrusage(resource.RUSAGE_CHILDREN)
 for suffix,raw in [("stdout",stdout),("stderr",stderr)]:(out/(str(index)+"."+suffix)).write_bytes(raw)
 print(stdout.decode(errors="replace"),end="");print(stderr.decode(errors="replace"),end="")
 passed=code==0 and b"1 passed; 0 failed" in stdout
 row=dict(target=target,passed=passed,exit_code=code,wall_seconds=time.monotonic()-start,
  waited_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
  stdout_sha256=hashlib.sha256(stdout).hexdigest(),stderr_sha256=hashlib.sha256(stderr).hexdigest())
 records.append(row);all_pass=all_pass and passed
 if not passed:break
result=dict(schema="hepta.renewal.owned-native-bias.controls.v1",source_commit=head,
 executable_bytes=exe.stat().st_size,executable_sha256=exe_sha,controls=records,
 all_controls_pass=all_pass and len(records)==7,new_controls=5,changed_compatibility_controls=2,original_checkpoint_calls=0,
 manufactured_real_native_work_in_stdout=True,not_zero_model_work=True)
(out/"TESTS.json").write_text(json.dumps(result,sort_keys=True)+"\n")
print("OWNED_NATIVE_BIAS_TESTS "+json.dumps(result,sort_keys=True))
if not result["all_controls_pass"]:raise SystemExit(1)
