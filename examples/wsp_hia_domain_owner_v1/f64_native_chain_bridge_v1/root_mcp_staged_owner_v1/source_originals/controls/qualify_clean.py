# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""New 24 MCP boundary tests and strict Clippy; old27 are listed, not re-executed."""
import hashlib
import sys
from pathlib import Path
_COMMON = Path(__file__).resolve().with_name("control_common.py").read_bytes()
if len(_COMMON) != 15829 or hashlib.sha256(_COMMON).hexdigest() != "7615122b0ab64db740a1c63617c368494742246e48afa1c84607dfb8c20114ab":
    raise RuntimeError("EXACT_PREVIOUSLY_REVIEWED_COMMON")
exec(compile(_COMMON, str(Path(__file__).with_name("control_common.py")), "exec"), globals())
import re
import shutil

def alarm(number, _frame):
    raise TimeoutError("CLEAN_OWNER_PHASE_SIGNAL:" + str(number))

def error_record(error):
    return {"type": type(error).__name__, "message": str(error)[:2000]}

def check_parent_work_cpu():
    used = resource.getrusage(resource.RUSAGE_SELF)
    need(used.ru_utime + used.ru_stime < 110, "PARENT_WORK_CPU_RESERVE_CHECKPOINT")

class CleanRunner(Runner):
    def run(self, *args, **kwargs):
        check_parent_work_cpu()
        return super().run(*args, **kwargs)

def artifacts(logpath, target, name, test=None):
    found = set()
    for line in Path(logpath).read_text().splitlines():
        try:
            value = parse(line)
        except (ValueError, RuntimeError):
            continue
        if not isinstance(value, dict):
            continue
        if value.get("reason") == "compiler-artifact" and value.get("target", {}).get("name") == name and value.get("executable"):
            if test is not None and value.get("profile", {}).get("test") is not test:
                continue
            if test:
                need(value["profile"].get("opt_level") == "0", "OPT0_REAL_TEST_BINARY")
            path = Path(value["executable"]).resolve(strict=True)
            need(path.is_relative_to(target), "ONLY_NEW_TARGET_EXECUTABLE")
            found.add(path)
    need(len(found) == 1, "ONE_ACTUAL_ARTIFACT")
    path = next(iter(found))
    return {"path": str(path), **identity(path, 536870912)}

def seal_controls(here):
    raw = identity(here / "CONTROL_SEAL.json", 65536, data=True)[1]
    sealed = parse(raw)
    need(sealed["schema"] == "wsp-f64-mcp-controls.v1" and
         set(sealed["files"]) == {"control_common.py", "stage_source.py", "qualify_clean.py", "CONFIG.json"},
         "FOUR_CONTROL_MEMBERS")
    for name, wanted in sealed["files"].items():
        identity(here / name, 262144, wanted)
    return pin(raw)

def main():
    here = Path(__file__).resolve().parent
    need(len(sys.argv) == 3 and len(sys.argv[1]) == len(sys.argv[2]) == 64, "EXACT_CONFIG_AND_REVIEW_ARGUMENTS")
    cfg = bounded_json({"path": str(here / "CONFIG.json"), "sha256": sys.argv[1]}, 262144)
    need(cfg["schema"] == "wsp-f64-mcp-boundary-build-config.v1" and cfg["status"] == "BOUND_NOT_RUN", "BOUND_CONFIG")
    root = Path(cfg["task_root"])
    need(here == root / "controls" and root.resolve(strict=True) == root, "NEW_TASK_CONTROL_LOCATION")
    limits = cfg["qualification_limits"]
    initialize_owner(cfg["cpu"], limits["parent_cpu_soft"], limits["parent_cpu_hard"],
                     limits["parent_as_soft"], limits["parent_as_hard"])
    identity(Path(sys.executable).resolve(), 33554432, cfg["python"])
    need(sys.version_info[:3] == (3, 14, 4) and sys.flags.isolated and
         sys.dont_write_bytecode and os.geteuid() == 1000, "FIXED_AI395_METADATA_RUNTIME")
    for number in (signal.SIGALRM, signal.SIGXCPU, signal.SIGINT, signal.SIGTERM):
        signal.signal(number, alarm)
    started = time.monotonic()
    whole_deadline = started + limits["wall"]
    work_deadline = whole_deadline - limits["finalization_reserve"]
    signal.alarm(limits["wall"] - limits["finalization_reserve"])
    workspace = root / "workspace"
    out = root / "qualification_attempt_v1"
    need(not out.exists() and not out.is_symlink(), "CREATE_ONLY_QUALIFICATION")
    os.umask(0o077)
    out.mkdir(mode=0o700)
    tmp = out / "tmp"
    tmp.mkdir(mode=0o700)
    target = out / "target"
    need(not target.exists() and not target.is_symlink(), "CLEAN_NEW_TARGET")
    syncdir(root)
    syncdir(out)
    need(os.environ.get("HOME") == "/home/qq" and "CARGO_HOME" not in os.environ,
         "ORIGINAL_HOME_AND_CARGO_REGISTRY_NOT_REBOUND")
    env = source_environment(cfg, tmp, target)
    for name in ("CLIPPY_ARGS", "CLIPPY_DRIVER_PATH", "SYSROOT", "LD_PRELOAD", "LD_LIBRARY_PATH"):
        env.pop(name, None)
    env["RUSTUP_TOOLCHAIN"] = "1.95.0-x86_64-unknown-linux-gnu"
    os.umask(0o022)
    runner = CleanRunner(out, cfg["cpu"], work_deadline, env)
    expected = None
    source_before = None
    stage_role = None
    result = {"schema": "wsp-f64-mcp-new24-qualification.v1", "status": "FAILED_OR_PARTIAL",
        "tests": [], "native_calls": 0, "model_calls": 0, "DP_calls": 0,
        "old27_tests": 0, "new_boundary_tests_planned": 24,
        "old34_tests": 0, "old22_contract_tests_executed": 0, "old8_semantic_tests_executed": 0,
        "operator_executed": False, "production_registration": False, "refs": 0,
        "automatic_retry": False, "old_source_or_target_write": False,
        "old_cache_or_old_binary_used": False, "clean_target": str(target),
        "full_project_CI_claimed": False, "runtime_entry_production_integration": "NOT_IMPLEMENTED",
        "protected_test_supersession": cfg["source_only_supersession"]}
    failure = None
    success = False
    try:
        controls_pin = seal_controls(here)
        complete = parse(identity(root / "STAGE_COMPLETE.json", 1048576, data=True)[1])
        stage_role = complete["STAGE_RESULT"]
        stage = bounded_json(stage_role, 1048576)
        need(stage["schema"] == "wsp-f64-mcp-source-stage.v1" and
             stage["status"] == "FORMATTED_ROOT_REVIEW_REQUIRED" and stage["failure"] is None and
             stage["controls_seal"] == controls_pin and stage["all_formatter_children_reaped"] is True and
             stage["archive_complete_member_readback"] is True and
             stage["archive_unchanged"] is True and complete["status"] == stage["status"],
             "COMPLETE_ORIGINAL_CLEAN_SOURCE_STAGE")
        review_role = {"path": str(root / "ROOT_POSTFORMAT_REVIEW.json"), "sha256": sys.argv[2]}
        review = bounded_json(review_role, 1048576)
        need(review["schema"] == "wsp-f64-mcp-root-postformat-review.v1" and
             review["status"] == "ROOT_GO_NEW24_ONLY" and review["stage_result"] == stage_role and
             review["source_snapshot"] == stage["final_snapshot"] and
             review["all_format_differences_reviewed"] is True and
             review["old27_rerun"] == 0 and review["native_calls"] == 0 and
             review["new_tests"] == cfg["tests"], "ROOT_EXACT_POSTFORMAT_GO")
        cfg["source_after"] = stage["new_source"]
        cfg["final_snapshot"] = stage["final_snapshot"]
        result["root_postformat_review"] = identity(review_role["path"], 1048576, review_role)
        expected = source_table(bounded_json({"path": str(root / "SOURCE_SNAPSHOT.json"),
                                             **cfg.get("final_snapshot")}, 4194304))
        check_parent_work_cpu()
        source_before = inventory(workspace, expected)
        need(source_before == cfg["source_after"], "FULL_FINAL_SOURCE_BEFORE_COMPILATION")
        for role in cfg["tools"].values():
            identity(role["path"], 536870912, role)
        need(memory_available() >= limits["free_memory_min"] and
             shutil.disk_usage(root).free >= limits["free_disk_min"], "UNCHANGED_CLEAN_BUILD_RESOURCE_ADMISSION")
        check_parent_work_cpu()
        need(time.monotonic() < work_deadline - 60, "ADMISSION_TIME")
        probe = save(tmp, "WRITE_PROBE.bin", bytes(1048576))
        save(out, "ADMISSION.json", canonical({"stage": stage_role, "controls_seal": controls_pin,
            "tools": cfg["tools"], "source_before": source_before,
            "free_memory": memory_available(), "free_disk": shutil.disk_usage(root).free,
            "write_probe": probe, "quota_headroom": "NOT_PROVEN_BEYOND_COMPLETED_1MIB_PROBE",
            "TMPDIR": str(tmp), "CARGO_TARGET_DIR": str(target),
            "HOME": "INHERITED_UNCHANGED", "cache_copied": False, "clean_target_absent_before_run": True}))
        for name, argv in (
            ("cargo",[cfg["tools"]["cargo"]["path"],"--version","--verbose"]),
            ("rustc",[cfg["tools"]["rustc"]["path"],"-vV"]),
            ("cargo-clippy",[cfg["tools"]["cargo-clippy"]["path"],"--version"]),
            ("clippy-driver",[cfg["tools"]["clippy-driver"]["path"],"-vV"])):
            row = runner.run("VERSION_"+name.replace("-","_"),argv,workspace,10,5,2147483648,True)
            need({k:row["stdout"][k] for k in ("bytes","sha256")} == cfg["version_stdout"][name] and
                 row["stderr"]["bytes"] == 0,"ACTUAL_MATCHED_1_95")
        cargo = cfg["tools"]["cargo"]["path"]
        options = ["--config","profile.test.package.hepta-runtime.opt-level=0",
                   "--config","profile.test.package.hepta-runtime.codegen-units=16",
                   "--config","profile.dev.package.hepta-runtime.opt-level=0",
                   "--config","profile.dev.package.hepta-runtime.codegen-units=16"]
        result["fmt_exit"] = runner.run("FMT_CHECK",[cargo,"fmt","--all","--","--check"],
                                      workspace,60,30,2147483648,True)["returncode"]
        lint = runner.run("CLIPPY_MATCHED_1_95",
             [cfg["tools"]["cargo-clippy"]["path"],"clippy",*options,"--offline","--locked",
              "--all-targets","--all-features","--","-D","warnings"],
             workspace,900,900,limits["child_as"],True)
        result["clippy_exit"] = lint["returncode"]
        build = runner.run("BUILD_TEST",[cargo,*options,"test","-vv","--offline","--locked",
              "--all-features","--lib","--no-run","--message-format=json"],
              workspace,1200,1200,limits["child_as"],True)
        result["build_test_exit"] = build["returncode"]
        result["test_binary"] = artifacts(build["stdout"]["path"],out/"target","hepta_runtime",True)
        binary = result["test_binary"]["path"]
        listing = runner.run("LIST",[binary,"mcp::wsp_domain_owner::f64_native_chain::","--list","--format=terse"],
                             workspace,15,10,2147483648,True)
        names = sorted(x[:-6] for x in Path(listing["stdout"]["path"]).read_text().splitlines() if x.endswith(": test"))
        need(names == cfg["all_listed_tests"] and len(names) == 51, "OLD27_PLUS_NEW24_LISTED")
        names = cfg["tests"]
        need(len(names) == 24, "ONLY_NEW24_EXECUTED")
        for i,name in enumerate(names,1):
            row=runner.run("TEST_%02d"%i,[binary,name,"--exact","--nocapture","--test-threads=1","--color=never"],
                           workspace,15,10,2147483648)
            text=Path(row["stdout"]["path"]).read_text()
            passed=row["returncode"]==0 and re.search(r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;",text) is not None
            result["tests"].append({"name":name,"pass":passed,"returncode":row["returncode"],"label":row["label"]})
        build=runner.run("BUILD_OPERATOR",[cargo,*options,"build","--offline","--locked","--all-features",
             "--example","wsp_f64_mcp","--message-format=json"],workspace,900,900,limits["child_as"],True)
        result["operator_build_exit"]=build["returncode"]
        result["operator_binary"]=artifacts(build["stdout"]["path"],out/"target","wsp_f64_mcp")
        success=len(result["tests"])==24 and all(x["pass"] for x in result["tests"])
    except BaseException as exc:
        failure = error_record(exc)
    finally:
        signal.alarm(0)
        for number in (signal.SIGINT, signal.SIGTERM):
            signal.signal(number, signal.SIG_IGN)
        phase_role = reap_role = None
        retention_errors = []
        try:
            signal.alarm(max(1, min(5, int(whole_deadline - time.monotonic()))))
            phase_role = save(out, "WORK_PHASE_END.json", canonical({
                "schema": "wsp-f64-work-ended-retention-pending.v1", "status": "RETENTION_PENDING",
                "failure": failure, "tests": result["tests"], "runs": runner.rows,
                "active_child": runner.active.pid if runner.active is not None else None,
                "new_source_snapshot": cfg.get("final_snapshot"), "native_calls": 0, "model_calls": 0}))
        except BaseException as exc:
            retention_errors.append({"phase": "work_receipt", **error_record(exc)})
            success = False
        finally:
            signal.alarm(0)
        clean = False
        runner.finish_errors = []
        try:
            remaining = int(whole_deadline - time.monotonic()) - limits["post_audit"] - limits["receipt"]
            need(remaining > 0, "NO_REAP_WINDOW")
            signal.alarm(min(limits["reap"], remaining))
            clean = runner.finish()
        except BaseException as exc:
            runner.finish_errors.append({"phase": "reap", **error_record(exc)})
            success = False
        finally:
            signal.alarm(0)
        try:
            signal.alarm(max(1, min(5, int(whole_deadline - time.monotonic()))))
            reap_role = save(out, "REAP_RESULT.json", canonical({
                "schema": "wsp-f64-reap-before-audit.v1", "all_descendants_reaped": clean,
                "finish_errors": runner.finish_errors, "work_phase": phase_role}))
        except BaseException as exc:
            retention_errors.append({"phase": "reap_receipt", **error_record(exc)})
            success = False
        finally:
            signal.alarm(0)
        final = {}
        try:
            remaining = int(whole_deadline - time.monotonic()) - limits["receipt"]
            need(remaining > 0, "NO_POST_AUDIT_WINDOW")
            signal.alarm(min(limits["post_audit"], remaining))
            final["controls_seal"] = seal_controls(here)
            if expected is not None:
                final["source"] = inventory(workspace, expected)
                need(final["source"] == cfg["source_after"], "FULL_SOURCE_AFTER")
            final["source_snapshot"] = identity(root / "SOURCE_SNAPSHOT.json", 4194304, cfg.get("final_snapshot"))
            if stage_role is not None:
                final["stage"] = identity(stage_role["path"], 1048576, stage_role)
            final["tools"] = {name: identity(role["path"], 536870912, role)
                              for name, role in cfg["tools"].items()}
        except BaseException as exc:
            final["failure"] = error_record(exc)
            success = False
        finally:
            signal.alarm(0)
        signal.alarm(max(1, min(limits["receipt"], int(whole_deadline - time.monotonic()))))
        success = (success and failure is None and clean and not runner.finish_errors and
                   not retention_errors and time.monotonic() < whole_deadline)
        result.update(status="PASS_NEW24_BUILD_FMT_STRICT_CLIPPY" if success else "FAILED_OR_PARTIAL",
            failure=failure, stage=stage_role, source_before=source_before, final_identities=final,
            runs=runner.rows, adopted_children=runner.adopted, finish_errors=runner.finish_errors,
            all_descendants_reaped=clean, tests_executed=len(result["tests"]),
            tests_passed=sum(row["pass"] for row in result["tests"]),
            wall_seconds=time.monotonic() - started, new_source_snapshot=cfg.get("final_snapshot"),
            work_phase=phase_role, reap_receipt=reap_role, retention_errors=retention_errors,
            finalization_windows={key: limits[key] for key in ("finalization_reserve", "reap", "post_audit", "receipt")},
            full_project_CI_claimed=False)
        role = save(out, "RESULTS.json", canonical(result))
        complete = save(out, "COMPLETE.json", canonical({"schema": "wsp-f64-mcp-new24-complete.v1",
            "status": result["status"], "RESULTS": role, "all_descendants_reaped": clean,
            "source_snapshot": cfg.get("final_snapshot"), "old_source_or_target_written": False,
            "native_calls": 0, "model_calls": 0}))
        print(canonical({"status": result["status"], "RESULTS": role, "COMPLETE": complete,
            "tests_passed": result["tests_passed"], "operator_executed": False}).decode(), end="")
        signal.alarm(0)
    return 0 if success else 1

if __name__ == "__main__":
    raise SystemExit(main())
