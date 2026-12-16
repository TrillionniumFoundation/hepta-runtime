"""Compile the real Runtime crate and execute 34 bounded source/unit cases.
8 unchanged adapter packet cases + 12 unchanged filesystem cases + 14 new
explicitly synthetic semantic/persisted-record cases. No native/model/H call.
"""
import argparse,ctypes,hashlib,json,os,pathlib,re,resource,signal,subprocess,sys,time
AUTHORITY_SHA="74efebc463e27dd4e93cf01d5b295a84478235b511d2024371f2281cd7ac183d"
FS_TARGET_PINS=[{"path":"src/mcp/server.rs","bytes":199832,"sha256":"4e259ca43ae3e2eac6a4911d8225cda472426b6c8a3190003f5af4d05d7bf0fc"},{"path":"src/mcp/weight_artifact.rs","bytes":20652,"sha256":"caac063cd71a35157d11c69d996680018fdb7da285d218d1a03f767eb0cf18c5"},{"path":"src/mcp/wsp_domain_owner/mod.rs","bytes":1532,"sha256":"6f69fdd6ec6f6ee23862eacd23b3d42ffe1214a08adce969bdcc66ac5c11605e"},{"path":"src/mcp/wsp_domain_owner/native_domain_verify_tests.rs","bytes":14396,"sha256":"74dbc67d3cc7ab2d680b1a9b0eba97b0c4d19af80acd2054d1d5ff5f34507c01"},{"path":"src/mcp/wsp_domain_owner/native_domain_verify.rs","bytes":17827,"sha256":"b09380fc2a8dc6777f8d914baaecdea440ec038e9a71d32e4e981c581dd353ef"},{"path":"src/mcp/wsp_domain_owner/native_receipt_adapter.rs","bytes":6074,"sha256":"f19372b223e88462bed68b920b5860327b245db10b51c846c8a7614ee8e5fdb5"},{"path":"src/mcp/wsp_domain_owner/staging_io.rs","bytes":7245,"sha256":"c4e077c7b51f1260219db4a7f64efd0e575cadc5ee305b00c79ee754b9d4aad2"},{"path":"src/mcp/wsp_domain_owner/staging_semantics_tests.rs","bytes":2971,"sha256":"20f34c54b860b00b1dd8de7036c4808a0c9057efec09ec64045af8efb8414baa"},{"path":"src/mcp/wsp_domain_owner/staging_store.rs","bytes":20454,"sha256":"a44c202397d3af4a0fa88ac440ab3ec175911bafd868ae523bca6e606f09b9d4"},{"path":"src/mcp/wsp_domain_owner/staging_tests.rs","bytes":17074,"sha256":"261901b6309aee65ab8e2c60d7faec1fb6a90a3260a7ba07ca7ca2c4bdb47039"},{"path":"src/mcp/wsp_domain_owner/staging_types.rs","bytes":11454,"sha256":"676ab641acd3dd204c14240f9e77b0c0d8271fb60a70d47482fe410174d3654e"},{"path":"src/mcp/wsp_domain_owner/staging.rs","bytes":9352,"sha256":"b3476227e7027b458874f143d7207656d8ccbee67bb791d71f11e3724ca224a1"}]
FS_EXPECTED_TESTS=["mcp::wsp_domain_owner::native_domain_verify::tests::current_f32_native_bridge_refuses_without_invoking_an_observer","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_all24_input_bindings_and_every_output_byte_are_checked","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_durable_metadata_does_not_equate_1024_with_risk_pass","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_full_controller_frame_rejects_partial_or_mismatched_history","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_old_objective_failure_overrides_new_optimistic_intervals","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_pass_keeps_parent_activation_and_native_counter_domain","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_private_manifest_requires_fixed_profile_image_and_unique_closed_fields","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_protocol_refusal_preserves_full_u64_and_untouched_distinct_output","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_q32_boundaries_refuse_out_of_domain_integer_words","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_receipt_chain_and_complete_input_hashes_bind_the_original_call","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_risk_fail_and_unresolved_are_successful_1024_transitions_requiring_rollback","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_stale_counters_wrong_operation_and_reserved_words_refuse","mcp::wsp_domain_owner::native_receipt_adapter::tests::alias_error_full_high_word_is_preserved","mcp::wsp_domain_owner::native_receipt_adapter::tests::duplicate_core_field_is_rejected","mcp::wsp_domain_owner::native_receipt_adapter::tests::exact_packet_decoder_does_not_claim_model_quality","mcp::wsp_domain_owner::native_receipt_adapter::tests::foreign_goal_or_qualified_image_is_rejected","mcp::wsp_domain_owner::native_receipt_adapter::tests::numeric_or_overflow_return_word_is_not_truncated","mcp::wsp_domain_owner::native_receipt_adapter::tests::refusing_gate_cannot_modify_distinct_output","mcp::wsp_domain_owner::native_receipt_adapter::tests::stderr_or_incomplete_bytes_refuses_commit","mcp::wsp_domain_owner::native_receipt_adapter::tests::summary_pass_field_is_not_an_authority","mcp::wsp_domain_owner::staging::semantics_tests::synthetic_1024_fail_and_unresolved_can_record_full_artifact_restoration","mcp::wsp_domain_owner::staging::semantics_tests::synthetic_1024_pass_cannot_be_relabelled_as_a_completed_native_rollback","mcp::wsp_domain_owner::staging::tests::absent_native_authority_refuses_before_pending_or_observation","mcp::wsp_domain_owner::staging::tests::actual_atomic_cas_rejects_other_before_and_accepts_exact_idempotent_after","mcp::wsp_domain_owner::staging::tests::actual_directory_flock_excludes_a_second_writer_and_stale_cas","mcp::wsp_domain_owner::staging::tests::actual_partial_temporary_is_retained_and_requires_explicit_reconciliation","mcp::wsp_domain_owner::staging::tests::actual_publish_plan_commit_and_inverse_restore_every_parent_byte","mcp::wsp_domain_owner::staging::tests::altered_current_or_artifact_cannot_become_a_new_trusted_head","mcp::wsp_domain_owner::staging::tests::exact_private_manifest_rejects_wrong_candidate_without_a_terminal_fixture","mcp::wsp_domain_owner::staging::tests::invalid_words_radius_or_window_do_not_create_pending_or_publish","mcp::wsp_domain_owner::staging::tests::operation_key_conflict_is_not_a_new_permission_after_completion","mcp::wsp_domain_owner::staging::tests::original_edit_key_recovers_each_real_filesystem_boundary_exactly_once","mcp::wsp_domain_owner::staging::tests::original_rollback_recovers_each_real_filesystem_boundary_without_extra_epoch","mcp::wsp_domain_owner::staging::tests::private_profiles_reject_real_symlinks_hardlinks_and_group_access"]
ALL_EXPECTED_TESTS=["mcp::wsp_domain_owner::native_domain_verify::tests::current_f32_native_bridge_refuses_without_invoking_an_observer","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_all24_input_bindings_and_every_output_byte_are_checked","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_durable_metadata_does_not_equate_1024_with_risk_pass","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_full_controller_frame_rejects_partial_or_mismatched_history","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_old_objective_failure_overrides_new_optimistic_intervals","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_pass_keeps_parent_activation_and_native_counter_domain","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_private_manifest_requires_fixed_profile_image_and_unique_closed_fields","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_protocol_refusal_preserves_full_u64_and_untouched_distinct_output","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_q32_boundaries_refuse_out_of_domain_integer_words","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_receipt_chain_and_complete_input_hashes_bind_the_original_call","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_risk_fail_and_unresolved_are_successful_1024_transitions_requiring_rollback","mcp::wsp_domain_owner::native_domain_verify::tests::synthetic_stale_counters_wrong_operation_and_reserved_words_refuse","mcp::wsp_domain_owner::native_receipt_adapter::tests::alias_error_full_high_word_is_preserved","mcp::wsp_domain_owner::native_receipt_adapter::tests::duplicate_core_field_is_rejected","mcp::wsp_domain_owner::native_receipt_adapter::tests::exact_packet_decoder_does_not_claim_model_quality","mcp::wsp_domain_owner::native_receipt_adapter::tests::foreign_goal_or_qualified_image_is_rejected","mcp::wsp_domain_owner::native_receipt_adapter::tests::numeric_or_overflow_return_word_is_not_truncated","mcp::wsp_domain_owner::native_receipt_adapter::tests::refusing_gate_cannot_modify_distinct_output","mcp::wsp_domain_owner::native_receipt_adapter::tests::stderr_or_incomplete_bytes_refuses_commit","mcp::wsp_domain_owner::native_receipt_adapter::tests::summary_pass_field_is_not_an_authority","mcp::wsp_domain_owner::owner_contract::tests::changed_pipeline_profile_or_artifact_refused","mcp::wsp_domain_owner::owner_contract::tests::changing_observation_timeout_does_not_change_worker_payload","mcp::wsp_domain_owner::owner_contract::tests::complete_candidate_allows_one_inverse_only_after_fence","mcp::wsp_domain_owner::owner_contract::tests::complete_original_restore_can_publish_fresh_parent","mcp::wsp_domain_owner::owner_contract::tests::decimal_u64_never_truncates_or_accepts_floats","mcp::wsp_domain_owner::owner_contract::tests::failed_whole_gzip_restore_quarantines","mcp::wsp_domain_owner::owner_contract::tests::full_json_numeric_generation_is_rejected","mcp::wsp_domain_owner::owner_contract::tests::host_failure_after_accept_needs_exact_state_reconstruction","mcp::wsp_domain_owner::owner_contract::tests::inverse_claim_cannot_hide_unresolved_original","mcp::wsp_domain_owner::owner_contract::tests::inverse_intent_never_replays_even_after_host_failure","mcp::wsp_domain_owner::owner_contract::tests::orphan_pending_state_never_authorizes_launch","mcp::wsp_domain_owner::owner_contract::tests::pending_new_key_does_not_create_second_owner","mcp::wsp_domain_owner::owner_contract::tests::pending_same_key_is_observation_only","mcp::wsp_domain_owner::owner_contract::tests::restore_uses_new_generation_and_revocation","mcp::wsp_domain_owner::owner_contract::tests::restored_bytes_without_reconstructed_fence_cannot_publish","mcp::wsp_domain_owner::owner_contract::tests::same_key_different_event_is_a_conflict","mcp::wsp_domain_owner::owner_contract::tests::stale_generation_epoch_revocation_refused","mcp::wsp_domain_owner::owner_contract::tests::terminal_without_full_original_output_cannot_repair","mcp::wsp_domain_owner::owner_contract::tests::unknown_acceptance_observes_original","mcp::wsp_domain_owner::owner_contract::tests::unknown_public_field_is_rejected","mcp::wsp_domain_owner::owner_contract::tests::untrusted_principal_cannot_enter","mcp::wsp_domain_owner::owner_contract::tests::valid_closed_request_prepares_only","mcp::wsp_domain_owner::staging::semantics_tests::synthetic_1024_fail_and_unresolved_can_record_full_artifact_restoration","mcp::wsp_domain_owner::staging::semantics_tests::synthetic_1024_pass_cannot_be_relabelled_as_a_completed_native_rollback","mcp::wsp_domain_owner::staging::tests::absent_native_authority_refuses_before_pending_or_observation","mcp::wsp_domain_owner::staging::tests::actual_atomic_cas_rejects_other_before_and_accepts_exact_idempotent_after","mcp::wsp_domain_owner::staging::tests::actual_directory_flock_excludes_a_second_writer_and_stale_cas","mcp::wsp_domain_owner::staging::tests::actual_partial_temporary_is_retained_and_requires_explicit_reconciliation","mcp::wsp_domain_owner::staging::tests::actual_publish_plan_commit_and_inverse_restore_every_parent_byte","mcp::wsp_domain_owner::staging::tests::altered_current_or_artifact_cannot_become_a_new_trusted_head","mcp::wsp_domain_owner::staging::tests::exact_private_manifest_rejects_wrong_candidate_without_a_terminal_fixture","mcp::wsp_domain_owner::staging::tests::invalid_words_radius_or_window_do_not_create_pending_or_publish","mcp::wsp_domain_owner::staging::tests::operation_key_conflict_is_not_a_new_permission_after_completion","mcp::wsp_domain_owner::staging::tests::original_edit_key_recovers_each_real_filesystem_boundary_exactly_once","mcp::wsp_domain_owner::staging::tests::original_rollback_recovers_each_real_filesystem_boundary_without_extra_epoch","mcp::wsp_domain_owner::staging::tests::private_profiles_reject_real_symlinks_hardlinks_and_group_access"]
def need(x,msg):
    if not x:raise RuntimeError(msg)
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def identity(path,limit=1024**3):
    p=pathlib.Path(path);need(p.is_absolute() and p.resolve()==p and not p.is_symlink(),"REGULAR_CANONICAL_INPUT")
    h=hashlib.sha256();n=0
    with p.open("rb") as f:
        before=os.fstat(f.fileno())
        for b in iter(lambda:f.read(1024**2),b""):
            n+=len(b);need(n<=limit,"READ_BUDGET");h.update(b)
        after=os.fstat(f.fileno())
    need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
      (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"INPUT_CHANGED")
    return {"path":str(p),"bytes":n,"sha256":h.hexdigest()}
def bound(path,pin,limit=16*1024**2,parse=False):
    got=identity(path,limit)
    need(got["sha256"]==pin["sha256"] and ("bytes" not in pin or got["bytes"]==pin["bytes"]),"EXACT_INPUT:"+str(path))
    return json.loads(pathlib.Path(path).read_bytes()) if parse else got
def write(path,value):
    raw=canonical(value)+b"\n"
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    path.chmod(0o400);return {"path":str(path),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def child_setup(parent,cpu,seconds,space):
    os.setsid();os.sched_setaffinity(0,{cpu});lib=ctypes.CDLL(None,use_errno=True)
    if lib.prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(124)
    resource.setrlimit(resource.RLIMIT_CPU,(seconds,seconds))
    resource.setrlimit(resource.RLIMIT_AS,(space,space))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_FSIZE,(512*1024**2,512*1024**2))
def stop(p):
    if p.poll() is not None:return p.wait()
    for sig,delay in ((signal.SIGTERM,2),(signal.SIGKILL,8)):
        try:os.killpg(p.pid,sig)
        except ProcessLookupError:pass
        try:return p.wait(timeout=delay)
        except subprocess.TimeoutExpired:pass
    return None
def children():
    result=set()
    for p in pathlib.Path("/proc/self/task").glob("*/children"):
        try:result.update(int(x) for x in p.read_text().split())
        except FileNotFoundError:pass
    return result
def reap():
    ended=[];deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        while True:
            try:pid,status=os.waitpid(-1,os.WNOHANG)
            except ChildProcessError:return ended,True
            if not pid:break
            ended.append({"pid":pid,"status":status})
        live=children()
        if not live:return ended,True
        for pid in live:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
        time.sleep(.05)
    return ended,not children()
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--stage-result",required=True);ap.add_argument("--stage-sha256",required=True)
    ap.add_argument("--toolchain-probe",required=True);ap.add_argument("--toolchain-probe-sha256",required=True)
    ap.add_argument("--toolchain-index",required=True,type=int);ap.add_argument("--out",required=True)
    ap.add_argument("--cpu",type=int,default=0);a=ap.parse_args();os.umask(0o022)
    here=pathlib.Path(__file__).resolve().parent
    auth=bound(here/"SOURCE_AUTHORITY.json",{"sha256":AUTHORITY_SHA},parse=True)
    stage=bound(pathlib.Path(a.stage_result),{"sha256":a.stage_sha256},parse=True)
    probe=bound(pathlib.Path(a.toolchain_probe),{"sha256":a.toolchain_probe_sha256},parse=True)
    need(stage["status"]=="COMPLETE" and stage["source_authority_sha256"]==AUTHORITY_SHA and
      stage["commit"]==auth["commit"] and stage["tree"]==auth["tree"],"ACTUAL_EXACT_STAGE")
    need(probe["schema"]=="hepta.wsp-adapter-existing-toolchain-probe.v1","ACTUAL_TOOLCHAIN_PROBE")
    need(0<=a.toolchain_index<len(probe["actual_toolchains"]),"EXISTING_TOOLCHAIN_INDEX")
    tool=probe["actual_toolchains"][a.toolchain_index]
    need(tool["matches_required_1_95_0"] is True,"RUST_1_95_0_REQUIRED_NO_AUTO_INSTALL")
    for name in ("rustc","cargo"):bound(pathlib.Path(tool[name]["path"]),tool[name],512*1024**2)
    workspace=pathlib.Path(stage["workspace"]);out=pathlib.Path(a.out)
    need(workspace.is_dir() and workspace.resolve()==workspace and out.is_absolute() and
      out.parent.resolve()==out.parent and out.parent.is_dir() and not out.exists() and
      not out.is_relative_to(workspace),"CREATE_ONLY_ISOLATED_TEST_OUTPUT")
    need(a.cpu in os.sched_getaffinity(0),"ADMITTED_CPU")
    import shutil
    memory=next(int(x.split()[1])*1024 for x in pathlib.Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemAvailable:"))
    disk=shutil.disk_usage(out.parent).free
    need(memory>=8*1024**3 and disk>=8*1024**3,"BUILD_RESOURCE_ADMISSION")
    out.mkdir(mode=0o700);logs=out/"logs";logs.mkdir(mode=0o700)
    lib=ctypes.CDLL(None,use_errno=True);need(lib.prctl(36,1,0,0,0)==0,"SUBREAPER")
    os.sched_setaffinity(0,{a.cpu});env=dict(os.environ)
    for name in list(env):
        if name.startswith(("RUSTFLAGS","RUSTDOCFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_ENCODED_RUSTFLAGS","CARGO_BUILD_RUSTC","CARGO_TARGET_")):
            env.pop(name,None)
    env.update(CARGO_NET_OFFLINE="true",CARGO_BUILD_JOBS="1",CARGO_INCREMENTAL="0",
      CARGO_TARGET_DIR=str(out/"target"),CARGO_PROFILE_DEV_DEBUG="0",CARGO_PROFILE_TEST_DEBUG="0",
      RUSTC=tool["rustc"]["path"],RUSTUP_SKIP_UPDATE_CHECK="1",RUST_BACKTRACE="0",NO_COLOR="1")
    need(pathlib.Path(tool["cargo"]["path"]).name=="cargo" and pathlib.Path(tool["rustc"]["path"]).name=="rustc","NO_RUSTUP_PROXY")
    runs=[];tests=[];failure=None;started=time.monotonic();active=None;all_reaped=True;adopted=[]
    def interrupted(sig,frame):raise TimeoutError("UNIT_OWNER_SIGNAL:"+str(sig))
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGALRM):signal.signal(sig,interrupted)
    signal.alarm(1800)
    def run(label,argv,wall,cpu,space):
        nonlocal active,all_reaped
        start=time.monotonic();rc=None;error=None
        stdout=logs/(label+".stdout");stderr=logs/(label+".stderr")
        with stdout.open("xb") as so,stderr.open("xb") as se:
            try:
                parent=os.getpid()
                active=subprocess.Popen(argv,cwd=workspace,env=env,stdin=subprocess.DEVNULL,stdout=so,stderr=se,
                  preexec_fn=lambda:child_setup(parent,a.cpu,cpu,space))
                while active.poll() is None:
                    need(time.monotonic()-start<=wall,"PROCESS_WALL:"+label)
                    need(stdout.stat().st_size<=32*1024**2 and stderr.stat().st_size<=16*1024**2,"PROCESS_OUTPUT_BOUND")
                    time.sleep(.1)
                rc=active.wait()
            except BaseException as exc:error={"type":type(exc).__name__,"message":str(exc)}
            finally:
                if active is not None:
                    rc=stop(active) if active.poll() is None else active.wait()
                so.flush();se.flush();os.fsync(so.fileno());os.fsync(se.fileno())
        more,clean=reap();adopted.extend(more);all_reaped=all_reaped and clean and rc is not None
        row={"label":label,"argv":argv,"returncode":rc,"error":error,
          "stdout":identity(stdout,32*1024**2),"stderr":identity(stderr,16*1024**2),
          "wall_seconds":time.monotonic()-start,"direct_child_reaped":rc is not None,"descendants_reaped":clean}
        runs.append(row);active=None;write(out/(label+".json"),row)
        need(error is None and rc is not None and clean,"PROCESS_OR_REAP_FAILED:"+label)
        return row
    def sources():
        inventory=bound(pathlib.Path(stage["original_inventory"]["path"]),stage["original_inventory"],parse=True)
        expected={x["path"]:x for x in inventory["files"]}
        for x in stage["overlays"]:expected[x["relative_path"]]=x
        for x in FS_TARGET_PINS:expected[x["path"]]=x
        need(len(expected)==auth["whole_workspace"]["blob_files"]+14,"EXACT_REAL_CRATE_FS_SLICE_FILE_SET")
        actual=set()
        for path in workspace.rglob("*"):
            need(not path.is_symlink(),"NO_WORKSPACE_SYMLINK")
            if path.is_file():actual.add(path.relative_to(workspace).as_posix())
            else:need(path.is_dir(),"NO_WORKSPACE_SPECIAL_FILE")
        need(actual==set(expected),"NO_UNBOUND_WORKSPACE_SOURCE")
        total=0
        for path,pin in expected.items():
            result=bound(workspace/path,pin,64*1024**2);total+=result["bytes"]
        return {"files":len(expected),"bytes_hashed":total,"original_tests_unchanged":30}
    result={}
    try:
        before=sources();write(out/"ADMISSION.json",{"stage_sha256":a.stage_sha256,
          "probe_sha256":a.toolchain_probe_sha256,"toolchain":tool,"memory_available_bytes":memory,
          "disk_available_bytes":disk,"cpu":a.cpu,"source_before":before,
          "compile_profile":{"debug_information":0,"jobs":1,"incremental":False,"locked":True,"offline":True,
            "target_package_override":{"package":"hepta-runtime","test_opt_level":0,"test_codegen_units":16},
            "dependency_profile_override":False,"diagnostic_verbose":2},
          "MCP_registration_source_added":True,"MCP_server_started":False,"scientific_calls":0,"automatic_retry":False})
        command=[tool["cargo"]["path"],"--config","profile.test.package.hepta-runtime.opt-level=0",
          "--config","profile.test.package.hepta-runtime.codegen-units=16",
          "test","-vv","--offline","--locked","--all-features","--lib",
          "--no-run","--message-format=json"]
        build=run("BUILD",command,1200,1200,6*1024**3)
        need(build["returncode"]==0,"RUST_BUILD_FAILED")
        binaries=[];actual_profiles=[]
        for line in pathlib.Path(build["stdout"]["path"]).read_text().splitlines():
            try:item=json.loads(line)
            except json.JSONDecodeError:continue
            if item.get("reason")=="compiler-artifact" and item.get("profile",{}).get("test") is True and item.get("target",{}).get("name")=="hepta_runtime" and item.get("executable"):
                need(item["profile"].get("opt_level")=="0","ACTUAL_TARGET_OPT_LEVEL_REQUIRED")
                actual_profiles.append(item["profile"]);binaries.append(item["executable"])
        need(len(set(binaries))==1,"ONE_REAL_LIBRARY_TEST_BINARY")
        binary=pathlib.Path(binaries[0]).resolve()
        need(binary.is_relative_to(out/"target"),"OWNED_TEST_BINARY")
        binary_pin=identity(binary)
        listing=run("LIST",[str(binary),"mcp::wsp_domain_owner::","--list","--format=terse"],15,10,2*1024**3)
        need(listing["returncode"]==0,"REAL_TEST_LIST_FAILED")
        names=sorted(line[:-6] for line in pathlib.Path(listing["stdout"]["path"]).read_text().splitlines() if line.endswith(": test"))
        need(names==ALL_EXPECTED_TESTS and len(names)==56,"EXACT_COMPLETE_WSP_TEST_LIST")
        names=FS_EXPECTED_TESTS
        for i,name in enumerate(names):
            test=run("TEST_%02d"%(i+1),[str(binary),name,"--exact","--nocapture","--test-threads=1","--color=never"],15,10,2*1024**3)
            text=pathlib.Path(test["stdout"]["path"]).read_text()
            passed=(test["returncode"]==0 and
              re.search(r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;",text) is not None)
            tests.append({"name":name,"pass":passed,"run_label":test["label"],"returncode":test["returncode"]})
        after=sources()
        result={"source_after":after,"binary":binary_pin,"tests":tests,
          "actual_target_compiler_artifact_profiles":actual_profiles,
          "tests_discovered":len(ALL_EXPECTED_TESTS),"tests_selected":len(names),"tests_executed":len(tests),"tests_passed":sum(t["pass"] for t in tests),
          "tests_failed":sum(not t["pass"] for t in tests)}
    except BaseException as exc:failure={"type":type(exc).__name__,"message":str(exc)}
    finally:
        signal.alarm(0)
        if active is not None:stop(active)
        more,clean=reap();adopted.extend(more);all_reaped=all_reaped and clean
        result.update(schema="hepta.wsp-native-verify-semantics-unit-actual.v1",
          status="PASS" if failure is None and len(tests)==34 and all(t["pass"] for t in tests) and all_reaped else "FAILED_OR_BLOCKED",
          failure=failure,tests=tests,tests_executed=len(tests),tests_passed=sum(t["pass"] for t in tests),
          tests_failed=sum(not t["pass"] for t in tests),runs=runs,all_descendants_reaped=all_reaped,
          adopted_children=adopted,wall_seconds=time.monotonic()-started,commit=auth["commit"],
          source_authority_sha256=AUTHORITY_SHA,stage_sha256=a.stage_sha256,
          toolchain_probe_sha256=a.toolchain_probe_sha256,schema_import_amendment=True,
          original_thirty_test_definitions_unchanged=True,compile_profile="ISOLATED_REAL_CRATE_VERIFY_SEMANTICS_OPT0_CGU16",
          requested_target_codegen_units=16,dependency_profile_override=False,
          full_release_CI_claimed=False,production_MCP_registration=0,native_gate_calls=0,
          model_calls=0,real_checkpoint_tests=0,tiny_safetensors_artifact_tests=True,network_effect_tests=0,
          original_adapter_test_subset_executed_here=8,original_owner_contract_tests_executed_here=0,fs_target_pins=FS_TARGET_PINS,refs=0,automatic_retry=False)
        pin=write(out/"RESULTS.json",result)
        print(canonical({"result":pin,"status":result["status"],"tests_executed":len(tests),
          "tests_passed":sum(t["pass"] for t in tests),"all_reaped":all_reaped}).decode())
    return 0 if result["status"]=="PASS" else 1
if __name__=="__main__":sys.exit(main())
