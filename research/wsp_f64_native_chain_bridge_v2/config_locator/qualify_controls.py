# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Pure parser/projection checks: no host, process enumeration, config or credential reads."""
import ast
import hashlib
import importlib.util
import json
import pathlib
import time

root=pathlib.Path(__file__).resolve().parent
start=time.monotonic()
source=(root/"observe_runtime.py").read_bytes()
ast.parse(source,filename="observe_runtime.py")
spec=importlib.util.spec_from_file_location("wsp_config_observer",root/"observe_runtime.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
rows=[]
def check(name,f):
 f()
 rows.append({"name":name,"status":"PASS"})
def eq(a,b):
 if a!=b:raise AssertionError("unequal")
def rejects(f):
 try:f()
 except (m.Refusal,ValueError):return
 raise AssertionError("accepted malformed")
normal=["/example/hepta-runtime","mcp","--runtime-config","/example/config.json"]
check("exact_mcp_config_flag",lambda:eq(m.parse_argv(normal),
 {"config_path":"/example/config.json","startup_receipt_flag":False}))
check("equals_config_encoding",lambda:eq(m.parse_argv(
 [normal[0],"mcp","--runtime-config=/example/config.json","--runtime-private-config-receipt"]),
 {"config_path":"/example/config.json","startup_receipt_flag":True}))
check("duplicate_config_refused",lambda:rejects(lambda:m.parse_argv(
 normal+["--runtime-config=/example/other.json"])))
check("unsupported_config_flag_refused",lambda:rejects(lambda:m.parse_argv(
 [normal[0],"mcp","--config","/example/config.json"])))
check("relative_path_refused",lambda:rejects(lambda:m.parse_argv(
 [normal[0],"mcp","--runtime-config","relative.json"])))
check("config_omission_refused",lambda:rejects(lambda:m.parse_argv([normal[0],"mcp"])))
check("wrong_subcommand_refused",lambda:rejects(lambda:m.parse_argv(
 [normal[0],"rea-worker","--runtime-config","/example/config.json"])))
check("different_executable_refused",lambda:rejects(lambda:m.parse_argv(
 ["/example/hepta-runtime-jobctl","mcp","--runtime-config","/example/config.json"])))
check("unrelated_secret_path_flags_not_retained",lambda:eq(m.parse_argv(normal+
 ["--ssh-key","/never/read/private.key","--auth-token-file","/never/read/http.token"]),
 {"config_path":"/example/config.json","startup_receipt_flag":False}))
check("missing_value_refused",lambda:rejects(lambda:m.parse_argv(
 [normal[0],"mcp","--runtime-config"])))
obj={"state_dir":"/private/state","hosts":{"rog":{"ssh_target":"SECRET_IDENTITY",
 "remote_state_dir":"/private/jobs","allow_execute":True,"execution_mode":"operator",
 "allowed_read_path_prefixes":["SECRET_READ_ROOT"],"protected_argument_substrings":["SECRET_RULE"],
 "privileged_actions":{"SECRET_ACTION":{"fixed_args":["SECRET_VALUE"]}}}},
 "hia_worker":{"secret_fixture":"SECRET_WORKER"}}
def redaction():
 p=m.projection(obj)
 eq(p["hosts"][0]["permissions"]["allow_execute"],True)
 eq(p["hosts"][0]["path_counts"]["allowed_read_path_prefixes_count"],1)
 if "SECRET" in json.dumps(p) or "/private" in json.dumps(p):
  raise AssertionError("projection contains private value")
check("capabilities_allowlist_omits_credentials_paths_actions",redaction)
check("integer_cannot_replace_permission_bool",lambda:rejects(lambda:m.projection(
 {"hosts":{"rog":{"allow_execute":1}}})))
check("unknown_execution_mode_refused",lambda:rejects(lambda:m.projection(
 {"hosts":{"rog":{"execution_mode":"unbounded"}}})))
check("duplicate_json_refused",lambda:rejects(lambda:m.decode(b'{"hosts":{},"hosts":{}}')))
check("nonfinite_json_refused",lambda:rejects(lambda:m.decode(b'{"x":NaN}')))
def deadline_propagates():
 try:m.keep_deadline(m.Refusal("WALL_DEADLINE"))
 except m.Refusal as e:
  eq(str(e),"WALL_DEADLINE")
  return
 raise AssertionError("deadline was suppressed")
check("deadline_propagates_through_per_process_catches",deadline_propagates)
check("ordinary_observation_error_can_be_recorded",lambda:eq(m.keep_deadline(m.Refusal("IO_BOUND")),None))
raw=(json.dumps({"schema":"wsp-runtime-discovery-pure-controls.v1","status":"PASS",
 "count":len(rows),"checks":rows,"source":{"bytes":len(source),
 "sha256":hashlib.sha256(source).hexdigest()},"wall_seconds":time.monotonic()-start,
 "actual_process_inventory":0,"host_calls":0,"SSH":0,"config_files_read":0,
 "credential_files_read":0,"native_calls":0,"Rust_tests":0,"models":0,
 "scope":"Pure parser/projection controls; not actual Runtime/config discovery."},
 sort_keys=True,indent=2)+"\n").encode()
(root/"CONTROL_RESULTS.json").write_bytes(raw)
print(json.dumps({"status":"PASS","count":len(rows),"result":{"bytes":len(raw),
 "sha256":hashlib.sha256(raw).hexdigest()}}))
