# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One corrected Clippy-only observation; no tests/operator/native/model execution."""
import hashlib
import sys
from pathlib import Path
COMMON = Path("/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v3/controls/control_common.py")
RAW = COMMON.read_bytes()
if len(RAW) != 10812 or hashlib.sha256(RAW).hexdigest() != "76eda13af228b2754118881bc415d56273646dc2807bc2ae4c179fa582ffbd59":
    raise RuntimeError("EXACT_EXECUTED_V3_COMMON")
exec(compile(RAW, str(COMMON), "exec"), globals())
import shutil
CONFIG = parse("{\"schema\":\"wsp-f64-clippy-only-config.v1\",\"task_root\":\"/home/qq/wsp_f64_clippy_only_20261215_5177_v1\",\"python\":{\"path\":\"/usr/bin/python3.14\",\"bytes\":7477160,\"sha256\":\"52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41\"},\"common\":{\"path\":\"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v3/controls/control_common.py\",\"bytes\":10812,\"sha256\":\"76eda13af228b2754118881bc415d56273646dc2807bc2ae4c179fa582ffbd59\"},\"metadata\":{\"path\":\"/home/qq/wsp_f64_clippy_toolchain_metadata_20261215_5177_v2/RESULTS.json\",\"bytes\":17680,\"sha256\":\"12a9de19055d3161a55f618ea32268a42f9a4f843a5adf75ec15f7da6ff53e2b\"},\"original_result\":{\"bytes\":31697,\"path\":\"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v3/qualification_attempt_v1/RESULTS.json\",\"sha256\":\"997ec2affdfb73a63f7067eb4066233c7e8753c0f7cb0e9c8ead818ab2a58c7d\"},\"original_stderr\":{\"bytes\":27505,\"path\":\"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v3/qualification_attempt_v1/logs/CLIPPY.stderr\",\"sha256\":\"6cfe4862a6bd4c3b5859a9cb8649f27fce8cb993cb6e56b5618641268e9b7cf1\"},\"original_stage\":{\"path\":\"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v2/STAGE_RESULT.json\",\"sha256\":\"5550f11950d23f63a7291ee7e88a63050b2872da4f1768e63e703284127dff50\",\"bytes\":7620},\"snapshot\":{\"bytes\":2092897,\"path\":\"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v2/SOURCE_SNAPSHOT.json\",\"sha256\":\"fbbc52066238a6589f14d977a26256a33048a229d7bf628284201c93a462d560\"},\"workspace\":\"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v2/workspace\",\"tools\":{\"cargo\":{\"path\":\"/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo\",\"bytes\":42185192,\"sha256\":\"841072d1d92f9e841d9ba5b0814182a0adf064acf4527cd120967b7bc49dcb66\"},\"cargo-clippy\":{\"path\":\"/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo-clippy\",\"bytes\":1263912,\"sha256\":\"b71b1263063707608daa1e9b231ad9d87507c11d6aa178ede2b01d8372d5effb\"},\"clippy-driver\":{\"path\":\"/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/clippy-driver\",\"bytes\":20339280,\"sha256\":\"81bd985ee50d78e9d8c5810f6ca836614d1bf95e0e8142f1ec5f42eb250ed729\"},\"rustc\":{\"path\":\"/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc\",\"bytes\":644784,\"sha256\":\"bff349e72704ff70bc08a234a3847338e797065bbedde5e556808bc87b7bf7c6\"}},\"version_stdout\":{\"cargo\":{\"bytes\":339,\"sha256\":\"c034ed37e1ee0ec102326f27e9b3b8fe6a481f8c8ad28df58a2e117b241c0f0e\"},\"cargo-clippy\":{\"bytes\":38,\"sha256\":\"35a36a02149eb682cc65a0f29c482942cab20c49fe19f75208155febbcbb78e8\"},\"clippy-driver\":{\"bytes\":196,\"sha256\":\"4fdff2578428e9c5c08ddd7a0d3079c1a106b1cdaa46e73e46f7cd32b0fb9cad\"},\"rustc\":{\"bytes\":196,\"sha256\":\"4fdff2578428e9c5c08ddd7a0d3079c1a106b1cdaa46e73e46f7cd32b0fb9cad\"}},\"original_test_binary\":{\"bytes\":177360328,\"path\":\"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v3/qualification_attempt_v1/target/debug/deps/hepta_runtime-9a846fe076293884\",\"sha256\":\"f79afab06686b92861f18a213ac265d3db54f0af7788a7f8d6cf64498dd7b16b\"},\"original_operator_binary\":{\"bytes\":18446584,\"path\":\"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v3/qualification_attempt_v1/target/debug/examples/wsp_f64_chain\",\"sha256\":\"14376a6eb5697d9d36d5d887b31ee4483d6f065a26870e3a8d8bb2cea171eefd\"},\"limits\":{\"cpu\":0,\"parent_cpu_soft\":90,\"parent_cpu_hard\":1000,\"parent_as_soft\":1073741824,\"parent_as_hard\":8589934592,\"child_as\":6442450944,\"clippy_cpu\":900,\"clippy_wall\":900,\"owner_wall\":1080,\"cleanup_wall\":20,\"H_wall\":1120,\"file_cap\":536870912,\"free_disk_min\":8589934592,\"memory_available_min\":8589934592}}")
ROOT = Path(CONFIG["task_root"])

def stopped(number, frame):
    raise TimeoutError("CLIPPY_ONLY_OWNER_SIGNAL:" + str(number))

def verify_tools():
    return {name: identity(row["path"], 536870912, row) for name, row in CONFIG["tools"].items()}

def main():
    need(Path(__file__).resolve() == ROOT / "clippy_only.py" and
         ROOT.resolve() == ROOT and os.geteuid() == 1000, "OWNED_NEW_EXECUTION_ROOT")
    identity(Path(sys.executable).resolve(), 33554432, CONFIG["python"])
    limits = CONFIG["limits"]
    initialize_owner(limits["cpu"], limits["parent_cpu_soft"], limits["parent_cpu_hard"],
                     limits["parent_as_soft"], limits["parent_as_hard"])
    os.umask(0o022)
    temporary = ROOT / "tmp"
    temporary.mkdir(mode=0o700)
    syncdir(ROOT)
    need(temporary.resolve() == temporary and temporary.stat().st_dev == ROOT.stat().st_dev,
         "TASK_OWNED_TEMP_SAME_FILESYSTEM")
    tool = CONFIG["tools"]
    toolbin = str(Path(tool["rustc"]["path"]).parent)
    need(os.environ.get("HOME") == "/home/qq" and "CARGO_HOME" not in os.environ,
         "ORIGINAL_HOME_AND_DEFAULT_CARGO_CACHE")
    env = dict(os.environ)
    for name in list(env):
        if name.startswith(("RUSTFLAGS", "RUSTDOCFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                            "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTC", "CARGO_TARGET_")) or name in (
                            "CLIPPY_ARGS", "CLIPPY_DRIVER_PATH", "SYSROOT", "LD_PRELOAD", "LD_LIBRARY_PATH"):
            env.pop(name, None)
    env.update(CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0",
        CARGO_TARGET_DIR=str(ROOT / "target"), CARGO_PROFILE_DEV_DEBUG="0", CARGO_PROFILE_TEST_DEBUG="0",
        RUSTC=tool["rustc"]["path"], CARGO=tool["cargo"]["path"], RUSTUP_SKIP_UPDATE_CHECK="1",
        RUSTUP_TOOLCHAIN="1.95.0-x86_64-unknown-linux-gnu", RUST_BACKTRACE="0", NO_COLOR="1",
        PATH=toolbin + ":/usr/bin:/bin", TMPDIR=str(temporary), TMP=str(temporary), TEMP=str(temporary))
    started = time.monotonic()
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(number, stopped)
    signal.alarm(limits["owner_wall"])
    run = Runner(ROOT, limits["cpu"], started + limits["owner_wall"], env)
    result = {"schema": "wsp-f64-clippy-only-result.v1", "status": "FAILED_OR_PARTIAL",
        "tests_executed": 0, "old25_rerun": 0, "old34_rerun": 0, "native_calls": 0,
        "model_calls": 0, "operator_executed": False, "full_project_CI_claimed": False,
        "old_failure_erased": False, "old_target_reused": False, "source_modified": False,
        "network": 0, "automatic_retry": False, "scope": "Clippy all-targets/all-features -D warnings only",
        "compiler_side_effect_scope": "Cargo check/build scripts may run; no test binary or Runtime operator is invoked."}
    before = None
    tools_before = None
    expected = None
    failure = None
    try:
        need(memory_available() >= limits["memory_available_min"] and
             shutil.disk_usage(ROOT).free >= limits["free_disk_min"], "CURRENT_CAPACITY_ADMISSION")
        probe = save(temporary, "ADMISSION.probe", bytes(1048576))
        tools_before = verify_tools()
        _, raw_meta = identity(CONFIG["metadata"]["path"], 1048576, CONFIG["metadata"], True)
        metadata = parse(raw_meta)
        need(metadata["status"] == "METADATA_COMPLETE" and metadata["all_descendants_reaped"] is True and
             metadata["matching_pair_roots"] == [str(Path(toolbin).parent)], "ACTUAL_TOOLCHAIN_OBSERVATION")
        _, raw_old = identity(CONFIG["original_result"]["path"], 1048576, CONFIG["original_result"], True)
        old = parse(raw_old)
        need(old["status"] == "FAILED_OR_PARTIAL" and old["tests_executed"] == old["tests_passed"] == 25 and
             old["tests_failed"] == 0 and old["fmt_exit"] == old["operator_build_exit"] == 0 and
             old["clippy_exit"] == 101 and old["all_descendants_reaped"] is True and
             old["native_calls"] == old["model_calls"] == 0, "RETAINED_V3_ACTUAL")
        _, old_error = identity(CONFIG["original_stderr"]["path"], 1048576, CONFIG["original_stderr"], True)
        need(b"E0514" in old_error, "ORIGINAL_MISMATCH_DIAGNOSTIC")
        save(ROOT, "ORIGINAL_V3_RESULTS.json", raw_old)
        save(ROOT, "ORIGINAL_V3_CLIPPY.stderr", old_error)
        save(ROOT, "TOOLCHAIN_OBSERVATION.original.json", raw_meta)
        save(ROOT, "CONFIG.json", canonical(CONFIG))
        stage = bounded_json(CONFIG["original_stage"])
        need(stage["workspace"] == CONFIG["workspace"] and
             stage["source_snapshot"] == CONFIG["snapshot"], "ORIGINAL_WORKSPACE_IDENTITY")
        snapshot = bounded_json(CONFIG["snapshot"], 4194304)
        expected = {x["path"]: x for x in snapshot["files"]}
        need(len(expected) == len(snapshot["files"]) == 11040, "EXACT_SOURCE_COUNT")
        before = inventory(Path(CONFIG["workspace"]), expected)
        need(before == {"files": 11040, "bytes": 250180870}, "UNCHANGED_SOURCE_CLOSURE")
        for key in ("original_test_binary", "original_operator_binary"):
            identity(CONFIG[key]["path"], 536870912, CONFIG[key])
        result["prior_artifacts_before"] = {key: CONFIG[key] for key in (
            "original_test_binary", "original_operator_binary")}
        save(ROOT, "ADMISSION.json", canonical({
            "source_before": before, "tool_pins": tools_before, "original_failure": CONFIG["original_result"],
            "metadata": CONFIG["metadata"], "temp_probe": probe,
            "free_disk": shutil.disk_usage(ROOT).free, "memory_available": memory_available(),
            "affinity": sorted(os.sched_getaffinity(0)), "limits": limits,
            "quota_headroom_for_complete_check": "NOT_PROVEN", "HOME": "INHERITED_UNCHANGED",
            "target": str(ROOT / "target"), "TMPDIR": str(temporary),
            "frontend_selection": "Direct pinned cargo-clippy, with explicit clippy argv token; no Cargo external-subcommand search."}))
        for name, flags in (("rustc", ["-vV"]), ("cargo", ["-Vv"]),
                            ("cargo-clippy", ["--version"]), ("clippy-driver", ["--rustc", "-vV"])):
            row = run.run("VERSION_" + name.replace("-", "_"),
                [tool[name]["path"]] + flags, Path(CONFIG["workspace"]), 5, 5, 2147483648, True)
            identity(row["stdout"]["path"], 16384, CONFIG["version_stdout"][name])
            need(row["stderr"]["bytes"] == 0, "CLEAN_VERSION_OUTPUT")
        # The fixed official frontend main uses args().skip(2), obtains Cargo
        # from CARGO, and chooses clippy-driver beside current_exe().
        # The explicit second token is required when bypassing Cargo dispatch.
        argv = [tool["cargo-clippy"]["path"], "clippy",
            "--config", "profile.test.package.hepta-runtime.opt-level=0",
            "--config", "profile.test.package.hepta-runtime.codegen-units=16",
            "--config", "profile.dev.package.hepta-runtime.opt-level=0",
            "--config", "profile.dev.package.hepta-runtime.codegen-units=16",
            "--offline", "--locked", "--all-targets", "--all-features", "--", "-D", "warnings"]
        row = run.run("CLIPPY_MATCHED_1_95", argv, Path(CONFIG["workspace"]),
                      limits["clippy_wall"], limits["clippy_cpu"], limits["child_as"])
        result["clippy_exit"] = row["returncode"]
        result["frontend"] = tool["cargo-clippy"]
        result["driver"] = tool["clippy-driver"]
        result["old_failed_command"] = next(x["argv"] for x in old["runs"] if x["label"] == "CLIPPY")
        result["effective_new_command"] = argv
    except BaseException as exc:
        failure = {"type": type(exc).__name__, "message": str(exc)[:4000]}
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.alarm(limits["cleanup_wall"])
        for number in (signal.SIGINT, signal.SIGTERM):
            signal.signal(number, signal.SIG_IGN)
        clean = run.finish()
        final = {}
        try:
            final["source"] = inventory(Path(CONFIG["workspace"]), expected) if expected is not None else None
            final["tools"] = verify_tools()
            final["previous_result"] = identity(CONFIG["original_result"]["path"], 1048576, CONFIG["original_result"])
            final["previous_stderr"] = identity(CONFIG["original_stderr"]["path"], 1048576, CONFIG["original_stderr"])
            final["previous_binaries"] = {key: identity(CONFIG[key]["path"], 536870912, CONFIG[key])
                for key in ("original_test_binary", "original_operator_binary")}
        except BaseException as exc:
            final["failure"] = {"type": type(exc).__name__, "message": str(exc)[:2000]}
        passed = failure is None and clean and result.get("clippy_exit") == 0 and before is not None and \
            final.get("source") == before and tools_before is not None and final.get("tools") == tools_before and \
            "failure" not in final
        result.update(status="PASS_CLIPPY_ONLY_MATCHED_1_95" if passed else "FAILED_OR_PARTIAL",
            failure=failure, source_before=before, final_readback=final, runs=run.rows,
            all_descendants_reaped=clean, adopted_children=run.adopted,
            wall_seconds=time.monotonic() - started)
        result_role = save(ROOT, "RESULTS.json", canonical(result))
        complete = save(ROOT, "COMPLETE.json", canonical({"RESULTS": result_role,
            "status": result["status"], "all_descendants_reaped": clean, "exit_code": 0 if passed else 1}))
        print(canonical({"status": result["status"], "RESULTS": result_role,
            "COMPLETE": complete, "tests_executed": 0, "native_calls": 0}).decode(), end="")
        signal.alarm(0)
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())
