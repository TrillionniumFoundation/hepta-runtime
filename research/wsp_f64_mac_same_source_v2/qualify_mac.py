# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One Mac same-source Rust qualification. Never executes the Runtime operator."""
import hashlib
import sys
from pathlib import Path
_COMMON = Path(__file__).resolve().with_name("mac_control_common.py")
_COMMON_RAW = _COMMON.read_bytes()
if len(_COMMON_RAW) != 18237 or hashlib.sha256(_COMMON_RAW).hexdigest() != "653fdcb90df2edf2d0091c59294abf6c52e9ef0ea73282ea5da7afbf00650980":
    raise RuntimeError("SEALED_MAC_CONTROL_COMMON")
exec(compile(_COMMON_RAW, str(_COMMON), "exec"), globals())
import argparse
import platform
import re
import shutil

def stopped(number, frame):
    raise TimeoutError("MAC_QUALIFICATION_SIGNAL:" + str(number))

def tool_admission(cfg):
    result = {}
    for name, role in cfg["tools"].items():
        result[name] = identity(Path(role["path"]).resolve(), 536870912, role)
    for name in ("clang", "xcrun", "runtime_config"):
        role = cfg[name]
        result[name] = identity(Path(role["path"]).resolve(), 536870912, role)
    return result

def parse_artifact_lines(path):
    with Path(path).open("rb") as stream:
        for line in stream:
            need(len(line) <= 2097152, "CARGO_JSON_LINE_LIMIT")
            try:
                value = parse(line)
            except (ValueError, RuntimeError, UnicodeError):
                continue
            if isinstance(value, dict):
                yield value

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage-sha256", required=True)
    args = ap.parse_args()
    here = Path(__file__).resolve().parent
    root = here.parent
    cfg = json_file(here / "CONFIG.json", 65536)
    seal = json_file(here / "CONTROL_SEAL.json", 65536)
    for row in seal["files"]:
        identity(here / safe_relative(row["path"]), 1048576, row)
    need(root == Path(cfg["task_root"]) and root.resolve(strict=True) == root and
         platform.system() == "Darwin" and platform.machine() == "arm64" and
         platform.python_version() == "3.9.6" and os.geteuid() == cfg["uid"], "MAC_OWNER_PROFILE")
    identity(Path(sys.executable).resolve(), 33554432, cfg["python"])
    stage_role = {"path": str(root / "STAGE_RESULT.json"), "sha256": args.stage_sha256}
    stage = json_file(stage_role["path"], 1048576, stage_role)
    need(stage["status"] == "SOURCE_READY_NOT_COMPILED" and
         stage["task_root"] == str(root) and stage["workspace"] == str(root / "workspace") and
         stage["source"] == {"files": 11040, "bytes": 250180870} and
         stage["base_commit"] == cfg["base_commit"] and stage["base_tree"] == cfg["base_tree"] and
         stage["controls"] == seal["files"] and
         stage["direct_children_reaped_and_groups_absent"] is True and
         stage["overlay_archive"] == cfg["overlay_archive"], "EXACT_COMPLETED_SOURCE_STAGE")
    snapshot_role = cfg["source_snapshot"]
    snapshot = json_file(root / "originals" / "SOURCE_SNAPSHOT.json", 4194304, snapshot_role)
    expected = {row["path"]: row for row in snapshot["files"]}
    need(len(expected) == 11040, "FULL_SOURCE_SNAPSHOT")
    selected = json_file(here / "EXPECTED_NEW_TESTS.json", 16384)
    tests_expected = selected["tests"]
    need(len(tests_expected) == len(set(tests_expected)) == 25 and
         tests_expected == sorted(tests_expected), "FIXED_25_TESTS")
    output = root / "qualification_attempt_v1"
    mkdir(output)
    temporary = output / "tmp"
    mkdir(temporary)
    os.umask(0o022)
    resource_contract = own_limits(120, 2400, 1073741824, 8589934592, 536870912)
    for sig in (signal.SIGALRM, signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, stopped)
    signal.alarm(2400)
    started = time.monotonic()
    workspace = root / "workspace"
    tool = cfg["tools"]
    toolbin = str(Path(tool["rustc"]["path"]).parent)
    env = dict(os.environ)
    for name in list(env):
        if name.startswith(("RUSTFLAGS", "RUSTDOCFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                            "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTC", "CARGO_TARGET_",
                            "DYLD_INSERT_LIBRARIES")):
            env.pop(name, None)
    env.update(CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0",
        CARGO_TARGET_DIR=str(output / "target"), CARGO_PROFILE_DEV_DEBUG="0",
        CARGO_PROFILE_TEST_DEBUG="0", RUSTC=tool["rustc"]["path"], RUSTFMT=tool["rustfmt"]["path"],
        CARGO=tool["cargo"]["path"], RUSTUP_SKIP_UPDATE_CHECK="1", RUST_BACKTRACE="0",
        NO_COLOR="1", PATH=toolbin + ":" + str(Path(cfg["clang"]["path"]).parent) +
        ":/usr/bin:/bin:/usr/sbin:/sbin", TMPDIR=str(temporary), TMP=str(temporary),
        TEMP=str(temporary), SDKROOT=cfg["sdk_path"], CC=cfg["clang"]["path"],
        CXX=cfg["clang"]["path"], CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER=cfg["clang"]["path"])
    runner = Runner(output / "logs", started + 2400, env)
    tests = []
    results = {}
    before = None
    protected = None
    failure = None
    try:
        need(shutil.disk_usage(root).free >= 12884901888, "MAC_BUILD_DISK_12GIB")
        write_new(temporary / "ADMISSION.probe", bytes(1048576), 1048576)
        protected = tool_admission(cfg)
        # The observed six binaries are pinned; their actual version outputs
        # must still agree before compilation. No rustup/toolchain installation.
        for name, flag in (("rustc", "-Vv"), ("cargo", "-Vv"),
                           ("clippy-driver", "-vV"), ("cargo-clippy", "-V")):
            row = runner.run("VERSION_" + name.replace("-", "_"),
                             [tool[name]["path"], flag], workspace, 10, 5, 2147483648, True)
            actual = identity(row["stdout"]["path"], 16384)
            need(actual == cfg["version_stdout"][name], "ACTUAL_MATCHED_MAC_TOOLCHAIN_VERSION")
        sdk_row = runner.run("SDK_PATH", [cfg["xcrun"]["path"], "--show-sdk-path"],
                             workspace, 10, 5, 2147483648, True)
        need(Path(sdk_row["stdout"]["path"]).read_text().strip() == cfg["sdk_path"], "CURRENT_SDK_PATH")
        vm = runner.run("VM_STAT", ["/usr/bin/vm_stat"], workspace, 10, 5, 1073741824, True, 65536)
        memory = Path(vm["stdout"]["path"]).read_text()
        page_size_match = re.search(r"page size of ([0-9]+) bytes", memory)
        need(page_size_match is not None, "VM_STAT_PAGE_SIZE")
        values = {}
        for line in memory.splitlines():
            match = re.fullmatch(r"(Pages free|Pages inactive|Pages speculative):\s+([0-9]+)\.", line.strip())
            if match:
                values[match.group(1)] = int(match.group(2))
        need(len(values) == 3, "VM_STAT_RECLAIMABLE_FIELDS")
        reclaimable = int(page_size_match.group(1)) * sum(values.values())
        need(reclaimable >= 8589934592, "MAC_MEMORY_ADMISSION_8GIB_RECLAIMABLE_ESTIMATE")
        before = inventory(workspace, expected)
        write_new(output / "ADMISSION.json", canonical({
            "stage": stage_role, "source_before": before, "tool_pins": protected,
            "memory_reclaimable_estimate": reclaimable, "memory_guaranteed": False,
            "free_disk": shutil.disk_usage(root).free, "quota_headroom": "NOT_PROVEN",
            "TMPDIR": str(temporary), "target": str(output / "target"),
            "HOME": "INHERITED_UNCHANGED", "cargo_cache": "Existing normal offline Cargo cache",
            "native_gate_calls": 0, "model_calls": 0, "operator_executed": False,
            "limits": cfg["qualification_limits"], "resource_contract": resource_contract, "tests": tests_expected}))
        cargo = tool["cargo"]["path"]
        profile = [cargo, "--config", "profile.test.package.hepta-runtime.opt-level=0",
                   "--config", "profile.test.package.hepta-runtime.codegen-units=16",
                   "--config", "profile.dev.package.hepta-runtime.opt-level=0",
                   "--config", "profile.dev.package.hepta-runtime.codegen-units=16"]
        fmt = runner.run("FMT_CHECK", [cargo, "fmt", "--all", "--", "--check"],
                         workspace, 60, 30, 2147483648)
        results["fmt_exit"] = fmt["returncode"]
        build = runner.run("BUILD_TEST", profile + ["test", "-vv", "--offline", "--locked",
            "--all-features", "--lib", "--no-run", "--message-format=json"],
            workspace, 1200, 1200, 6442450944, True)
        binaries = set()
        for item in parse_artifact_lines(build["stdout"]["path"]):
            if item.get("reason") == "compiler-artifact" and item.get("profile", {}).get("test") is True and item.get("target", {}).get("name") == "hepta_runtime" and item.get("executable"):
                need(item["profile"].get("opt_level") == "0", "ACTUAL_OPT0_TEST_BINARY")
                binaries.add(item["executable"])
        need(len(binaries) == 1, "ONE_MAC_CRATE_TEST_BINARY")
        binary = Path(next(iter(binaries))).resolve(strict=True)
        need(binary.is_relative_to(output / "target"), "OWNED_MAC_TEST_BINARY")
        results["test_binary"] = {"path": str(binary), **identity(binary, 536870912)}
        with binary.open("rb") as handle:
            need(handle.read(8) == bytes.fromhex("cffaedfe0c000001"), "MAC_MACHO_TEST")
        listing = runner.run("LIST", [str(binary), selected["prefix"], "--list", "--format=terse"],
                             workspace, 15, 10, 2147483648, True)
        names = sorted(line[:-6] for line in Path(listing["stdout"]["path"]).read_text().splitlines()
                       if line.endswith(": test"))
        need(names == tests_expected, "EXACT_NEW25_NO_OLD_QUALIFICATION")
        for number, name in enumerate(names, 1):
            row = runner.run("TEST_%02d" % number, [str(binary), name, "--exact", "--nocapture",
                "--test-threads=1", "--color=never"], workspace, 15, 10, 2147483648)
            text = Path(row["stdout"]["path"]).read_text()
            passed = row["returncode"] == 0 and re.search(
                r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;", text) is not None
            tests.append({"name": name, "label": row["label"], "pass": passed, "returncode": row["returncode"]})
        example = runner.run("BUILD_OPERATOR", profile + ["build", "--offline", "--locked",
            "--all-features", "--example", "wsp_f64_chain", "--message-format=json"],
            workspace, 900, 900, 6442450944)
        results["operator_build_exit"] = example["returncode"]
        if example["returncode"] == 0:
            examples = {item["executable"] for item in parse_artifact_lines(example["stdout"]["path"])
                if item.get("reason") == "compiler-artifact" and
                   item.get("target", {}).get("name") == "wsp_f64_chain" and item.get("executable")}
            need(len(examples) == 1, "ONE_MAC_OPERATOR_BINARY")
            operator = Path(next(iter(examples))).resolve(strict=True)
            need(operator.is_relative_to(output / "target"), "OWNED_MAC_OPERATOR")
            results["operator_binary"] = {"path": str(operator), **identity(operator, 536870912)}
            with operator.open("rb") as handle:
                need(handle.read(8) == bytes.fromhex("cffaedfe0c000001"), "MAC_MACHO_OPERATOR")
        clippy_profile = [tool["cargo-clippy"]["path"], "clippy"] + profile[1:]
        clippy = runner.run("CLIPPY", clippy_profile + ["--offline", "--locked",
            "--all-targets", "--all-features", "--", "-D", "warnings"],
            workspace, 900, 900, 6442450944)
        results["clippy_exit"] = clippy["returncode"]
        need(tool_admission(cfg) == protected, "TOOL_OR_CONFIG_CHANGED")
        results["source_after"] = inventory(workspace, expected)
        need(results["source_after"] == before, "SOURCE_CHANGED")
    except BaseException as exc:
        failure = {"type": type(exc).__name__, "message": str(exc)[:4000]}
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.alarm(20)
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, signal.SIG_IGN)
        clean = runner.finish()
        try:
            source_final = inventory(workspace, expected)
        except BaseException as exc:
            source_final = {"failure": str(exc)[:1000]}
        try:
            protected_final = tool_admission(cfg)
        except BaseException as exc:
            protected_final = {"failure": str(exc)[:1000]}
        passed = failure is None and clean and before is not None and source_final == before and \
            protected is not None and protected_final == protected and \
            len(tests) == 25 and all(x["pass"] for x in tests) and \
            results.get("fmt_exit") == results.get("operator_build_exit") == results.get("clippy_exit") == 0
        results.update(schema="wsp-f64-mac-same-source-qualification.v1",
            status="PASS_NEW25_BUILD_FMT_CLIPPY" if passed else "FAILED_OR_PARTIAL",
            failure=failure, tests=tests, tests_executed=len(tests),
            tests_passed=sum(x["pass"] for x in tests), runs=runner.rows,
            stage=stage_role, source_snapshot=snapshot_role, source_final=source_final,
            protected_final=protected_final, resource_contract=resource_contract, wall_seconds=time.monotonic() - started,
            direct_children_reaped_and_groups_absent=clean,
            descendant_scope="Darwin: waited direct children and observed each process group absent; no Linux subreaper or escaped-session claim.",
            native_gate_calls=0, patch_calls=0, model_calls=0, planner_calls=0, DP_calls=0,
            old34_tests_rerun=0, linux25_rerun=False,
            qualification_scope="25 same source tests compiled and run once for the new native Mac platform",
            operator_executed=False, production_registration=False, config_mutations=False,
            automatic_retry=False, remote_refs_changed=False, full_project_CI_claimed=False,
            no_default_features="NOT_RUN", nextest_all_targets="NOT_RUN", release_build="NOT_RUN")
        result_role = write_new(output / "RESULTS.json", canonical(results), 1048576)
        complete = write_new(output / "COMPLETE.json", canonical({
            "status": results["status"], "RESULTS": result_role,
            "direct_children_reaped_and_groups_absent": clean, "native_gate_calls": 0,
            "model_calls": 0, "source_unchanged": source_final == before}))
        print(canonical({"status": results["status"], "RESULTS": result_role,
            "COMPLETE": complete, "tests_passed": results["tests_passed"],
            "operator_executed": False}).decode(), end="")
        signal.alarm(0)
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())
