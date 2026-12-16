# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Single new27 amended-source qualification; never execute Runtime/native/model."""
import hashlib
import sys
from pathlib import Path
_COMMON_PATH = Path(__file__).resolve().with_name("control_common.py")
_COMMON_RAW = _COMMON_PATH.read_bytes()
if len(_COMMON_RAW) != 15829 or hashlib.sha256(_COMMON_RAW).hexdigest() != "7615122b0ab64db740a1c63617c368494742246e48afa1c84607dfb8c20114ab":
    raise RuntimeError("SEALED_COMMON")
exec(compile(_COMMON_RAW, str(_COMMON_PATH), "exec"), globals())
import argparse
import re
import shutil

def interrupted(sig, frame):
    raise TimeoutError("QUALIFICATION_OWNER_SIGNAL:" + str(sig))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage-sha256", required=True)
    ap.add_argument("--snapshot-sha256", required=True)
    args = ap.parse_args()
    here = Path(__file__).resolve().parent
    cfg = parse(sealed_here(here, "CONFIG.json",
                {"bytes": 11487, "sha256": "624a70c05a4b9cf4faaa48181193992b59d28c4b9f2804f6c7dfacfa5b639138"}, 32768))
    root = Path(cfg["task_root"])
    need(here == root / "controls" and root.resolve() == root, "OWNED_QUALIFIER")
    limits = cfg["qualification_limits"]
    initialize_owner(cfg["cpu"], limits["cpu_parent_soft"], limits["cpu_parent_hard"],
                     limits["as_parent_soft"], limits["as_parent_hard"])
    identity(Path(sys.executable).resolve(), 33554432, cfg["python"])
    need(sys.version_info[:3] == (3, 14, 4) and sys.dont_write_bytecode and
         os.geteuid() == 1000, "OBSERVED_LINUX_PYTHON_UID")
    stage_role = {"path": str(root / "STAGE_RESULT.json"), "sha256": args.stage_sha256}
    stage = bounded_json(stage_role)
    need(stage["schema"] == "wsp-f64-lint-amended-source-stage.v1" and
         stage["status"] == "SOURCE_FORMATTED_ROOT_REVIEW_REQUIRED_NOT_COMPILED" and
         stage["task_root"] == str(root) and stage["workspace"] == str(root / "workspace") and
         stage["all_descendants_reaped"] is True and stage["Rust_builds"] == 0 and
         stage["Rust_tests"] == 0 and stage["native_calls"] == stage["model_calls"] == 0 and
         stage["source_review"] == cfg["source_review"] and
         stage["tests_selected"] == cfg["test27"], "ROOT_BOUND_REVIEWED_STAGE")
    need(stage["source_snapshot"]["path"] == str(root / "SOURCE_SNAPSHOT.json") and
         stage["source_snapshot"]["sha256"] == args.snapshot_sha256, "ROOT_BOUND_FORMATTED_SNAPSHOT")
    need(set(Path(x["path"]).name for x in stage["control_files"]) ==
         {"CONFIG.json", "control_common.py", "qualify_owner.py", "CHANGES.json",
          "EXPECTED_TESTS.json", "REVIEW.original.json"}, "CONTROL_FILE_SET")
    for role in stage["control_files"]:
        need(Path(role["path"]).parent == here, "CONTROL_ROLE_PARENT")
        identity(role["path"], 1048576, role)
    for role in cfg["tools"].values():
        identity(role["path"], 536870912, role)
    need(stage["toolchain"] == cfg["tools"], "EXACT_MATCHED_TOOLCHAIN")
    expected = source_table(bounded_json(stage["source_snapshot"], 4194304))
    old_table = source_table(bounded_json(cfg["old_snapshot"], 4194304))
    need(len(expected) == cfg["preformat_source"]["files"] and
         set(expected) == set(old_table) | set(cfg["format_scope"]), "SOURCE_NAMESPACE")
    for name, row in old_table.items():
        if name not in cfg["format_scope"]:
            need(expected[name] == row, "UNEDITED_SOURCE_AND_OLD_TESTS_PIN")
    workspace = root / "workspace"
    out = root / "qualification_attempt_v1"
    need(not out.exists() and not out.is_symlink(), "ONE_NEW_QUALIFICATION_CLAIM")
    os.umask(0o077); out.mkdir(mode=0o700); syncdir(root)
    tmp = out / "tmp"; tmp.mkdir(mode=0o700); syncdir(out)
    need(tmp.resolve() == tmp and tmp.stat().st_dev == root.stat().st_dev and
         tmp.stat().st_uid == os.geteuid() and (tmp.stat().st_mode & 0o7777) == 0o700,
         "PRIVATE_TASK_TMPDIR")
    started = time.monotonic()
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(sig, interrupted)
    signal.alarm(limits["wall"])
    env = source_environment(cfg, tmp, out / "target")
    os.umask(0o022)
    runner = Runner(out, cfg["cpu"], started + limits["wall"], env)
    result = {"schema": "wsp-f64-lint-amended-new27-qualification.v1",
              "status": "FAILED_OR_PARTIAL", "stage": stage_role,
              "source_snapshot": stage["source_snapshot"],
              "source_review": cfg["source_review"], "tests": [],
              "native_calls": 0, "model_calls": 0, "DP_calls": 0,
              "operator_executed": False, "old34_tests": 0,
              "old22_contract_tests_executed": 0, "old8_semantic_tests_executed": 0,
              "new27_scope": "Same original25 test sources plus two new controls on amended source",
              "controller_network_calls": 0, "cargo_offline": True, "network_isolation_claimed": False,
              "production_registration": False, "config_mutations": False,
              "refs": 0, "automatic_retry": False, "previous_target_reused": False,
              "full_project_CI_claimed": False, "new_model_quality_claimed": False,
              "runtime_entry_production_integration": "NOT_IMPLEMENTED"}
    failure = None
    before = old_before = protected_before = None
    results = {}
    try:
        need(memory_available() >= cfg["admission"]["free_memory_min"] and
             shutil.disk_usage(root).free >= cfg["admission"]["free_disk_min"],
             "CURRENT_BUILD_RESOURCE_ADMISSION")
        before = inventory(workspace, expected)
        old_before = inventory(Path(cfg["old_workspace"]), old_table)
        need(before == stage["source"] and old_before == cfg["old_source"], "SOURCE_BEFORE")
        protected_before = [
            {"path": role["path"], **identity(role["path"], 536870912, role)}
            for role in protected_originals(cfg)]
        probe = save(tmp, "ADMISSION.probe", bytes(cfg["admission"]["probe_bytes"]))
        save(out, "ADMISSION.json", canonical({
            "stage": stage_role, "source_before": before, "old_source_before": old_before,
            "old_protected_before": protected_before, "toolchain": cfg["tools"],
            "memory_available": memory_available(), "free_disk": shutil.disk_usage(root).free,
            "affinity": sorted(os.sched_getaffinity(0)), "task_tmpdir": str(tmp),
            "temporary_write_fsync_readback": probe, "quota_headroom": "NOT_PROVEN",
            "HOME": "INHERITED_UNCHANGED", "CARGO_TARGET_DIR": env["CARGO_TARGET_DIR"],
            "tests_selected": cfg["test27"], "child_FSIZE": 536870912,
            "source_lint_changes": "Nine edits and one external two-control file",
            "support_change": "Pair.changed must equal plan.support; a permitted-but-unused slot now rejects",
            "old25_sources_unchanged": True, "old22_and8_sources_unchanged": True}))
        versions = [
            ("rustc", ["-vV"]), ("cargo", ["-Vv"]),
            ("cargo-clippy", ["--version"]), ("clippy-driver", ["--rustc", "-vV"])]
        for name, tail in versions:
            row = runner.run("VERSION_" + name.replace("-", "_"),
                             [cfg["tools"][name]["path"], *tail], workspace,
                             10, 5, 2147483648, True)
            need({k: row["stdout"][k] for k in ("bytes", "sha256")} ==
                 cfg["version_stdout"][name] and row["stderr"]["bytes"] == 0,
                 "ACTUAL_SAME_1_95_VERSION:" + name)
        cargo = cfg["tools"]["cargo"]["path"]
        options = ["--config", "profile.test.package.hepta-runtime.opt-level=0",
                   "--config", "profile.test.package.hepta-runtime.codegen-units=16",
                   "--config", "profile.dev.package.hepta-runtime.opt-level=0",
                   "--config", "profile.dev.package.hepta-runtime.codegen-units=16"]
        profile = [cargo, *options]
        fmt = runner.run("FMT_CHECK", [cargo, "fmt", "--all", "--", "--check"],
                         workspace, 60, 30, 2147483648, True)
        results["fmt_exit"] = fmt["returncode"]
        build = runner.run("BUILD_TEST", profile + [
            "test", "-vv", "--offline", "--locked", "--all-features", "--lib",
            "--no-run", "--message-format=json"],
            workspace, 1200, 1200, limits["child_as"], True)
        results["build_test_exit"] = build["returncode"]
        binaries = set()
        profiles = []
        for line in Path(build["stdout"]["path"]).read_text().splitlines():
            try:
                item = parse(line)
            except (ValueError, RuntimeError):
                continue
            if not isinstance(item, dict):
                continue
            if item.get("reason") == "compiler-artifact" and item.get("profile", {}).get("test") is True and item.get("target", {}).get("name") == "hepta_runtime" and item.get("executable"):
                need(item["profile"].get("opt_level") == "0", "ACTUAL_TEST_OPT0")
                binaries.add(item["executable"])
                profiles.append(item["profile"])
        need(len(binaries) == 1, "ONE_REAL_CRATE_TEST_ELF")
        binary = Path(next(iter(binaries))).resolve()
        need(binary.is_relative_to(out / "target"), "OWNED_TEST_ELF")
        results["test_binary"] = {"path": str(binary), **identity(binary, 536870912)}
        results["actual_compiler_profiles"] = profiles
        listed = runner.run("LIST", [str(binary), "mcp::wsp_domain_owner::f64_native_chain::",
                                     "--list", "--format=terse"],
                            workspace, 15, 10, 2147483648, True)
        names = sorted(line[:-6] for line in Path(listed["stdout"]["path"]).read_text().splitlines()
                       if line.endswith(": test"))
        need(names == cfg["test27"] and len(names) == 27, "EXACT_NEW27_LIST")
        for index, name in enumerate(names, 1):
            row = runner.run("TEST_%02d" % index,
                             [str(binary), name, "--exact", "--nocapture",
                              "--test-threads=1", "--color=never"],
                             workspace, 15, 10, 2147483648)
            output = Path(row["stdout"]["path"]).read_text()
            passed = row["returncode"] == 0 and re.search(
                r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;", output) is not None
            result["tests"].append({"name": name, "pass": passed,
                                    "returncode": row["returncode"], "label": row["label"]})
        example = runner.run("BUILD_OPERATOR", profile + [
            "build", "--offline", "--locked", "--all-features",
            "--example", "wsp_f64_chain", "--message-format=json"],
            workspace, 900, 900, limits["child_as"])
        results["operator_build_exit"] = example["returncode"]
        if example["returncode"] == 0:
            found = set()
            for line in Path(example["stdout"]["path"]).read_text().splitlines():
                try:
                    item = parse(line)
                except (ValueError, RuntimeError):
                    continue
                if isinstance(item, dict) and item.get("reason") == "compiler-artifact" and item.get("target", {}).get("name") == "wsp_f64_chain" and item.get("executable"):
                    found.add(Path(item["executable"]).resolve())
            need(len(found) == 1, "ONE_OPERATOR_ELF")
            operator = next(iter(found))
            need(operator.is_relative_to(out / "target"), "OWNED_OPERATOR_ELF")
            results["operator_binary"] = {"path": str(operator), **identity(operator, 536870912)}
        clippy_argv = [cfg["tools"]["cargo-clippy"]["path"], "clippy", *options,
                       "--offline", "--locked", "--all-targets", "--all-features",
                       "--", "-D", "warnings"]
        lint = runner.run("CLIPPY_MATCHED_1_95", clippy_argv,
                          workspace, 900, 900, limits["child_as"])
        results["clippy_exit"] = lint["returncode"]
        results["matched_clippy_argv"] = clippy_argv
    except BaseException as exc:
        failure = {"type": type(exc).__name__, "message": str(exc)[:4000]}
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, signal.SIG_DFL); signal.alarm(limits["cleanup"])
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, signal.SIG_IGN)
        clean = runner.finish()
        final_identities = {}
        try:
            final_identities["source_after"] = inventory(workspace, expected)
            final_identities["old_source_after"] = inventory(Path(cfg["old_workspace"]), old_table)
            final_identities["old_protected_after"] = [
                {"path": role["path"], **identity(role["path"], 536870912, role)}
                for role in protected_originals(cfg)]
            for role in cfg["tools"].values():
                identity(role["path"], 536870912, role)
            need(final_identities["source_after"] == before and
                 final_identities["old_source_after"] == old_before and
                 final_identities["old_protected_after"] == protected_before,
                 "WHOLE_SOURCE_TOOLS_AND_OLD_ARTIFACTS_UNCHANGED")
        except BaseException as exc:
            final_identities["failure"] = {"type": type(exc).__name__, "message": str(exc)[:2000]}
        tests = result["tests"]
        passed = failure is None and before is not None and "failure" not in final_identities and \
                 clean and len(tests) == 27 and all(row["pass"] for row in tests) and \
                 all(results.get(k) == 0 for k in (
                     "fmt_exit", "build_test_exit", "operator_build_exit", "clippy_exit"))
        result.update(results)
        result.update(
            status="PASS_NEW27_BUILD_FMT_MATCHED_CLIPPY" if passed else "FAILED_OR_PARTIAL",
            failure=failure, final_identities=final_identities, tests_executed=len(tests),
            tests_passed=sum(row["pass"] for row in tests),
            tests_failed=sum(not row["pass"] for row in tests),
            same25_rerun_on_new_amended_source=sum(row["name"] in cfg["test25"] for row in tests),
            new_amendment_controls_executed=sum(row["name"] not in cfg["test25"] for row in tests),
            runs=runner.rows, adopted_children=runner.adopted,
            all_descendants_reaped=clean, finish_errors=runner.finish_errors,
            wall_seconds=time.monotonic() - started,
            no_default_features_tests="NOT_RUN", release_build="NOT_RUN",
            nextest_all_targets="NOT_RUN", Mac_build_and_tests="NOT_RUN",
            temporary_directory=str(tmp), child_file_bytes_max=536870912,
            source_bound_support="Exact equality, not allowed support superset")
        result_pin = save(out, "RESULTS.json", canonical(result))
        complete = save(out, "COMPLETE.json", canonical({
            "schema": "wsp-f64-lint-amended-new27-complete.v1",
            "status": result["status"], "RESULTS": result_pin,
            "source_snapshot": stage["source_snapshot"],
            "all_descendants_reaped": clean, "operator_executed": False,
            "native_calls": 0, "models": 0,
            "authority": "Requires original H authoritative exit/output-complete readback"}))
        print(canonical({"status": result["status"], "RESULTS": result_pin,
                         "COMPLETE": complete, "tests": len(tests),
                         "passed": sum(row["pass"] for row in tests),
                         "reaped": clean, "native_calls": 0}).decode(), end="")
        signal.alarm(0)
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())
