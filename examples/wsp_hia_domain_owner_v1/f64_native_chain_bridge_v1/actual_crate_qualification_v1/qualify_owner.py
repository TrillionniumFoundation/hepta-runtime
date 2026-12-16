# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One real isolated Rust qualification. Does not execute the operator example."""
import sys
from pathlib import Path
import hashlib
_COMMON = Path(__file__).resolve().with_name("control_common.py")
_COMMON_RAW = _COMMON.read_bytes()
if len(_COMMON_RAW) != 10810 or hashlib.sha256(_COMMON_RAW).hexdigest() != "4d27c57eb0a441f4b0a9acd88900edc6e93445621b4dadfbaf3ead8ffce089f5":
    raise RuntimeError("SEALED_CONTROL_COMMON")
exec(compile(_COMMON_RAW, str(_COMMON), "exec"), globals())
import argparse
import re
import shutil

EXPECTED_TESTS = ["mcp::wsp_domain_owner::f64_native_chain::artifact::tests::exact_read_bias97_and_inverse","mcp::wsp_domain_owner::f64_native_chain::artifact::tests::full_u64_and_lower_hex_are_not_lossy","mcp::wsp_domain_owner::f64_native_chain::artifact::tests::integer_above_binary64_precision_is_protected","mcp::wsp_domain_owner::f64_native_chain::artifact::tests::protected_belief_or_wrong_support_rejected","mcp::wsp_domain_owner::f64_native_chain::artifact::tests::signed_zero_is_a_real_word_change","mcp::wsp_domain_owner::f64_native_chain::artifact::tests::whole_gzip_and_all196_restore_are_required","mcp::wsp_domain_owner::f64_native_chain::journal::tests::link_and_escape_do_not_become_original","mcp::wsp_domain_owner::f64_native_chain::journal::tests::original_cannot_be_overwritten","mcp::wsp_domain_owner::f64_native_chain::journal::tests::oversize_has_no_published_content","mcp::wsp_domain_owner::f64_native_chain::journal::tests::same_namespace_concurrent_owner_is_rejected","mcp::wsp_domain_owner::f64_native_chain::owner::tests::changed_key_or_timeout_cannot_be_used","mcp::wsp_domain_owner::f64_native_chain::owner::tests::different_original_intent_is_not_resubmitted","mcp::wsp_domain_owner::f64_native_chain::owner::tests::explicit_remote_mapping_is_bounded","mcp::wsp_domain_owner::f64_native_chain::owner::tests::preexisting_intent_never_calls_native_start","mcp::wsp_domain_owner::f64_native_chain::packet::tests::all196_success_is_exact","mcp::wsp_domain_owner::f64_native_chain::packet::tests::duplicate_keys_cannot_change_return_or_authority","mcp::wsp_domain_owner::f64_native_chain::packet::tests::high_u64_refusal_is_not_truncated_to_success","mcp::wsp_domain_owner::f64_native_chain::packet::tests::stderr_and_changed_inputs_fail_closed","mcp::wsp_domain_owner::f64_native_chain::packet::tests::wrong_word_or_partial_output_is_rejected","mcp::wsp_domain_owner::f64_native_chain::rollback::tests::counter_exhaustion_has_no_wrapped_state","mcp::wsp_domain_owner::f64_native_chain::rollback::tests::high_return_is_full_width_and_refusal_output_untouched","mcp::wsp_domain_owner::f64_native_chain::rollback::tests::known_fail_and_unresolved_also_restore","mcp::wsp_domain_owner::f64_native_chain::rollback::tests::original_controller_must_match_all_model_bindings","mcp::wsp_domain_owner::f64_native_chain::rollback::tests::pass_restores_with_new_generation_epoch_and_revocation","mcp::wsp_domain_owner::f64_native_chain::rollback::tests::stale_receipt_rejected"]
CONFIG_PIN = {"bytes":2483,"sha256":"20cbbbceeced13da0ec0cfab9c309d0b5ff01df85994333154517067a7f74d96"}

def interrupted(sig, frame):
    raise TimeoutError("QUALIFICATION_OWNER_SIGNAL:" + str(sig))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage-sha256", required=True)
    args = ap.parse_args()
    here = Path(__file__).resolve().parent
    _, raw = identity(here / "CONFIG.json", 32768, CONFIG_PIN, True)
    cfg = parse(raw)
    root = Path(cfg["task_root"])
    stage_role = {"path": str(root / "STAGE_RESULT.json"), "sha256": args.stage_sha256}
    stage = bounded_json(stage_role)
    need(stage["status"] == "SOURCE_INSTALLED_NOT_COMPILED" and
         stage["reference_commit"] == cfg["original_reference_branch"] and
         stage["actual_export_commit"] == cfg["actual_export_commit"] and
         stage["old_result"] == cfg["old_result"], "ROOT_BOUND_STAGE")
    for row in stage["control_files"]:
        identity(Path(row["path"]), 1048576, row)
    for row in stage["toolchain"].values():
        identity(row["path"], 536870912, row)
    workspace = Path(stage["workspace"])
    need(workspace == root / "workspace", "OWNED_WORKSPACE")
    snapshot = bounded_json(stage["source_snapshot"], 4194304)
    expected = {row["path"]: row for row in snapshot["files"]}
    need(len(expected) == stage["source_count"], "WHOLE_STAGE_SNAPSHOT")
    out = root / "qualification_attempt_v1"
    need(root.is_dir() and root.resolve() == root and not out.exists(), "ONE_QUALIFICATION_CLAIM")
    out.mkdir(mode=0o700)
    syncdir(root)
    os.umask(0o022)
    limits = cfg["qualification_limits"]
    initialize_owner(cfg["cpu"], limits["cpu_parent_soft"], limits["cpu_parent_hard"],
                     limits["as_parent_soft"], limits["as_parent_hard"])
    identity(Path(sys.executable).resolve(), 33554432, cfg["python"])
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(sig, interrupted)
    signal.alarm(limits["wall"])
    started = time.monotonic()
    tool = stage["toolchain"]
    env = dict(os.environ)
    for name in list(env):
        if name.startswith(("RUSTFLAGS", "RUSTDOCFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                            "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTC", "CARGO_TARGET_")):
            env.pop(name, None)
    toolbin = str(Path(tool["rustc"]["path"]).parent)
    env.update(CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0",
               CARGO_TARGET_DIR=str(out / "target"), CARGO_PROFILE_DEV_DEBUG="0",
               CARGO_PROFILE_TEST_DEBUG="0", RUSTC=tool["rustc"]["path"],
               RUSTFMT=tool["rustfmt"]["path"], RUSTUP_SKIP_UPDATE_CHECK="1",
               RUST_BACKTRACE="0", NO_COLOR="1", PATH=toolbin + ":/usr/bin:/bin")
    run = Runner(out, cfg["cpu"], started + limits["wall"], env)
    failure = None
    tests = []
    results = {}
    before = None
    try:
        need(memory_available() >= 8589934592 and shutil.disk_usage(root).free >= 8589934592,
             "BUILD_RESOURCE_ADMISSION")
        before = inventory(workspace, expected)
        save(out, "ADMISSION.json", canonical({"source_before": before, "stage": stage_role,
             "toolchain": tool, "memory_available": memory_available(),
             "free_disk": shutil.disk_usage(root).free, "affinity": sorted(os.sched_getaffinity(0)),
             "compile_profile": "native34 OPT0_CGU16 for target package only",
             "feature": "all-features", "tests_selected": EXPECTED_TESTS,
             "native_calls": 0, "model_calls": 0, "network_effect_tests": 0,
             "old34_rerun": False, "automatic_retry": False}))
        cargo = tool["cargo"]["path"]
        profile = [cargo, "--config", "profile.test.package.hepta-runtime.opt-level=0",
                   "--config", "profile.test.package.hepta-runtime.codegen-units=16",
                   "--config", "profile.dev.package.hepta-runtime.opt-level=0",
                   "--config", "profile.dev.package.hepta-runtime.codegen-units=16"]
        # Formatting is check-only. Preserve a failed formatting gate and still
        # collect independent compile/test diagnostics, without rewriting source.
        fmt = run.run("FMT_CHECK", [cargo, "fmt", "--all", "--", "--check"],
                      workspace, 60, 30, 2147483648)
        results["fmt_exit"] = fmt["returncode"]
        build = run.run("BUILD_TEST", profile + ["test", "-vv", "--offline", "--locked",
            "--all-features", "--lib", "--no-run", "--message-format=json"],
            workspace, 1200, 1200, limits["child_as"], True)
        binaries = set()
        profiles = []
        for line in Path(build["stdout"]["path"]).read_text().splitlines():
            try:
                item = parse(line)
            except (ValueError, RuntimeError):
                continue
            if item.get("reason") == "compiler-artifact" and item.get("profile", {}).get("test") is True and item.get("target", {}).get("name") == "hepta_runtime" and item.get("executable"):
                need(item["profile"].get("opt_level") == "0", "ACTUAL_TEST_OPT0")
                binaries.add(item["executable"])
                profiles.append(item["profile"])
        need(len(binaries) == 1, "ONE_REAL_CRATE_TEST_BINARY")
        binary = Path(next(iter(binaries))).resolve()
        need(binary.is_relative_to(out / "target"), "OWNED_TEST_BINARY")
        results["test_binary"] = {"path": str(binary), **identity(binary, 536870912)}
        results["actual_compiler_profiles"] = profiles
        listing = run.run("LIST", [str(binary), "mcp::wsp_domain_owner::f64_native_chain::",
                       "--list", "--format=terse"], workspace, 15, 10, 2147483648, True)
        names = sorted(line[:-6] for line in Path(listing["stdout"]["path"]).read_text().splitlines()
                       if line.endswith(": test"))
        need(names == EXPECTED_TESTS, "EXACT_NEW25_TEST_NAMES_NO_OLD_QUALIFICATION")
        for number, name in enumerate(names, 1):
            result = run.run("TEST_%02d" % number,
                [str(binary), name, "--exact", "--nocapture", "--test-threads=1", "--color=never"],
                workspace, 15, 10, 2147483648)
            text = Path(result["stdout"]["path"]).read_text()
            passed = result["returncode"] == 0 and re.search(
                r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;", text) is not None
            tests.append({"name": name, "pass": passed, "label": result["label"],
                          "returncode": result["returncode"]})
        example = run.run("BUILD_OPERATOR", profile + ["build", "--offline", "--locked",
                         "--all-features", "--example", "wsp_f64_chain", "--message-format=json"],
                         workspace, 900, 900, limits["child_as"])
        results["operator_build_exit"] = example["returncode"]
        if example["returncode"] == 0:
            found = []
            for line in Path(example["stdout"]["path"]).read_text().splitlines():
                try:
                    item = parse(line)
                except (ValueError, RuntimeError):
                    continue
                if item.get("reason") == "compiler-artifact" and item.get("target", {}).get("name") == "wsp_f64_chain" and item.get("executable"):
                    found.append(Path(item["executable"]).resolve())
            need(len(set(found)) == 1 and found[0].is_relative_to(out / "target"), "ONE_OPERATOR_BINARY")
            results["operator_binary"] = {"path": str(found[0]), **identity(found[0], 536870912)}
        clippy = run.run("CLIPPY", profile + ["clippy", "--offline", "--locked", "--all-targets",
                         "--all-features", "--", "-D", "warnings"],
                         workspace, 900, 900, limits["child_as"])
        results["clippy_exit"] = clippy["returncode"]
        results["source_after"] = inventory(workspace, expected)
        need(results["source_after"] == before, "SOURCE_CHANGED_BY_QUALIFICATION")
    except BaseException as exc:
        failure = {"type": type(exc).__name__, "message": str(exc)[:4000]}
    finally:
        signal.alarm(0)
        # Finalization has its own hard alarm. If exhausted, keep the claim and
        # partial originals; never infer PASS or replay from a missing receipt.
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.alarm(20)
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, signal.SIG_IGN)
        clean = run.finish()
        try:
            source_final = inventory(workspace, expected)
        except BaseException as exc:
            source_final = {"failed": str(exc)[:1000]}
        passed = failure is None and before is not None and source_final == before and \
                 len(tests) == 25 and all(x["pass"] for x in tests) and clean and \
                 results.get("fmt_exit") == results.get("operator_build_exit") == results.get("clippy_exit") == 0
        results.update(schema="wsp-f64-real-crate-qualification.v1",
             status="PASS_NEW25_BUILD_FMT_CLIPPY" if passed else "FAILED_OR_PARTIAL",
             failure=failure, tests=tests, tests_executed=len(tests),
             tests_passed=sum(x["pass"] for x in tests), tests_failed=sum(not x["pass"] for x in tests),
             runs=run.rows, all_descendants_reaped=clean, adopted_children=run.adopted,
             source_final=source_final, source_snapshot=stage["source_snapshot"], stage=stage_role,
             wall_seconds=time.monotonic() - started, native_calls=0, model_calls=0, DP_calls=0,
             planner_calls=0, old34_tests_rerun=0, operator_binary_executed=False,
             production_registration=False, config_mutations=False, refs=0, automatic_retry=False,
             full_release_CI_claimed=False, no_default_features_tests="NOT_RUN",
             release_build="NOT_RUN", nextest_all_targets="NOT_RUN")
        result_pin = save(out, "RESULTS.json", canonical(results))
        print(canonical({"status": results["status"], "RESULTS": result_pin,
                         "tests": len(tests), "passed": sum(x["pass"] for x in tests),
                         "reaped": clean, "native_calls": 0}).decode(), end="")
        signal.alarm(0)
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())
