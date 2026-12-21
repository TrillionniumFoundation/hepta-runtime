"""Metadata-only one-shot freeze. Never imports any target/compiler/reference."""
import ast
import difflib
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat

ROOT = Path(__file__).resolve().parent
KEY = "wsp601614-hia-midpoint-cut-aggregate40-20261221-v1"

WORKER_LIMITS = {
    "INPUT_FRAMES.bin": 513024,
    "REFERENCE_FRAMES.bin": 513024,
    "NATIVE_FRAMES.bin": 513024,
    "CORE_PROGRAM.json": 1048576,
    "MACHINE_TEXT.bin": 262144,
    "MACHINE_OBJECT.o": 524288,
    "midpoint_aggregate.so": 524288,
    "COMMAND_LOG.json": 2097152,
    "BUILD_RESULT.json": 131072,
    "EMISSION_RECEIPT.json": 16384,
    "CASE_AXIS.json": 131072,
    "REFERENCE_RESULTS.jsonl": 131072,
    "CALL_RESULTS.jsonl": 262144,
    "EVENTS.jsonl": 262144,
    "INPUT_BYTE_CHECK_BEFORE.json": 131072,
    "INPUT_BYTE_CHECK_AFTER.json": 131072,
    "IMPORTED_SOURCE_CLOSURE.json": 131072,
    "HOST_PROFILE_BEFORE.json": 16384,
    "HOST_PROFILE_AFTER.json": 16384,
    "RESULT.json": 131072,
    "PACK_MANIFEST.json": 131072
}

def need(ok, text):
    if not ok:
        raise ValueError(text)


def pin(path, role, private):
    original = Path(path).absolute()
    resolved = original.resolve(strict=True)
    st = resolved.stat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "single-link pin")
    if private:
        need(original == resolved and st.st_uid == os.getuid(), "own direct private input")
        os.chmod(resolved, 0o600)
        st = resolved.stat()
    data = resolved.read_bytes()
    return {"path": str(original), "resolved": str(resolved), "role": role,
            "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "private": private,
            "metadata": {"uid": st.st_uid, "gid": st.st_gid,
                         "mode": stat.S_IMODE(st.st_mode), "nlink": st.st_nlink}}


def write(path, obj):
    raw = (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    with path.open("xb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    os.chmod(path, 0o600)
    need(path.read_bytes() == raw, "complete metadata publication")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def main():
    old = json.loads((ROOT / "retained_compiler_protocol.json").read_bytes())
    before_build = json.loads((ROOT / "RETAINED_ORIGINAL_COMPILER_BUILD.json").read_bytes())
    need(before_build["implementation_sha256"] ==
         "446868e3b5becd42493082d5965901f0349d9d34846bbf819ec80e6e80cf5a4d",
         "original actual integer compiler identity")
    generation = json.loads((ROOT / "generation_actual_v1/RESULT.json").read_bytes())
    need(generation["passed"] and generation["source_text_intents"] ==
         generation["source_text_returns"] == 1 and
         all(generation[k] == 0 for k in
             ("assembler", "verify", "emit", "link", "fixture", "reference", "native", "ELF_load")),
         "one complete prior text generation, zero science")
    inputs = []
    for base, role in ((ROOT / "source", "source"), (ROOT / "driver", "driver")):
        for f in sorted(base.glob("*.py")):
            ast.parse(f.read_bytes(), filename=str(f))
            inputs.append(pin(f, role, True))
        need(not (base / "__pycache__").exists(), "no local compiled cache")
    compiler = []
    for original in old["compiler_pins"]:
        rel = Path(original["path"]).relative_to(old["compiler_root"])
        item = pin(ROOT / "compiler_repo" / rel, "compiler", True)
        need(item["sha256"] == original["sha256"] and item["bytes"] == original["bytes"],
             "unchanged original compiler: " + str(rel))
        inputs.append(item); compiler.append(item)
    need(len(compiler) == 99 and sum(x["bytes"] for x in compiler) == 2224700,
         "complete retained compiler99 closure")
    text_pin = pin(ROOT / "generation_actual_v1/midpoint_aggregate.hepta", "generated_hia", True)
    need(text_pin["sha256"] == generation["text"]["sha256"] and
         text_pin["bytes"] == generation["text"]["bytes"] == 99627, "actual generated text")
    inputs.append(text_pin)
    retained = ["retained_compiler_protocol.json", "RETAINED_ORIGINAL_COMPILER_BUILD.json",
                "generation/generate_once.py", "generation/PROTOCOL_SOURCE_TEXT.json",
                "generation/REQUEST_SOURCE_TEXT.json", "generation/TOOL_ORIGINAL.json",
                "generation_actual_v1/RESULT.json", "SOURCE_TEXT_CLAIM_V1/INTENT.json",
                "SOURCE_TEXT_CLAIM_V1/TERMINAL.json", "METHOD_EXECUTION_ZH.md",
                "ABI_V2_ADDENDUM_ZH.md", "freeze_preparation.py",
                "retained_source_v1/SOURCE_LIBRARY_RETENTION.json",
                "retained_source_v1/ABI_FOR_REVIEW_ZH.md",
                "retained_source_v1/FUNCTIONAL_GATE_PLAN.json"]
    retained += [str(f.relative_to(ROOT)) for f in
                 sorted((ROOT / "retained_source_v1/original_producer").glob("*.py"))]
    inputs += [pin(ROOT / f, "retained_source_or_method", True) for f in retained]
    platform = {}
    for prior in old["host_pins"]:
        item = pin(prior["path"], "platform", False)
        need(item["sha256"] == prior["sha256"] and item["bytes"] == prior["bytes"],
             "original platform bytes: " + prior["path"])
        platform[item["path"]] = item
    python = old["python"]["resolved"]
    stdlib = Path(python).parent.parent / "lib/python3.12"
    modules = {"fractions": stdlib / "fractions.py", "numbers": stdlib / "numbers.py",
               "decimal": stdlib / "decimal.py", "ctypes": stdlib / "ctypes/__init__.py",
               "ctypes._endian": stdlib / "ctypes/_endian.py", "struct": stdlib / "struct.py",
               "hashlib": stdlib / "hashlib.py", "subprocess": stdlib / "subprocess.py"}
    for name in ("math", "_decimal", "resource", "_ctypes", "mmap", "_struct",
                 "_hashlib", "_posixsubprocess"):
        found = list((stdlib / "lib-dynload").glob(name + ".cpython-312-*.so"))
        need(len(found) == 1, "one fixed platform module: " + name)
        modules[name] = found[0]
    for f in list(modules.values()) + [Path("/usr/bin/timeout"),
            Path("/usr/lib/x86_64-linux-gnu/libm.so.6"),
            Path("/usr/include/x86_64-linux-gnu/bits/fenv.h")]:
        platform[str(f)] = pin(f, "platform", False)
    inputs += list(platform.values())
    need(len({x["path"] for x in inputs}) == len(inputs), "unique exact input paths")
    need(8 in os.sched_getaffinity(0), "fixed available CPU8")
    driver = ROOT / "driver"
    execution, claim = ROOT / "actual_v1", ROOT / "CLAIM_V1"
    need(not execution.exists() and not claim.exists(), "scientific request never started")
    parsed = ast.parse((driver / "case_factory.py").read_bytes())
    values = [n.value for n in parsed.body if isinstance(n, ast.Assign) and
              any(isinstance(t, ast.Name) and t.id == "NAMES" for t in n.targets)]
    need(len(values) == 1, "one literal fixed axis")
    names = ast.literal_eval(values[0])
    need(len(names) == 40, "literal forty names, no factory execution")
    statuses = [0] * 14 + [1, 1, 1, 2, 2, 3, 3, 4, 4, 5] + [0] * 9 + [1, 2, 3, 4, 4, 4, 4]
    need(len(statuses) == 40 and sum(WORKER_LIMITS.values()) == 7617536, "fixed status/output bounds")
    p = {"schema": "hepta.midpoint-aggregate.functional40.protocol.v1", "key": KEY,
         "execution_state": "FROZEN_READY_FOR_ROOT_ADMISSION",
         "execution_authorization": "root unique normal request only",
         "preparation_root": str(driver), "source_root": str(ROOT / "source"),
         "compiler_root": str(ROOT / "compiler_repo"), "execution_root": str(execution),
         "worker_root": str(execution / "worker"), "claim_root": str(claim), "cpu": 8,
         "host": {"python": python, "linker": old["linker"]["resolved"],
                  "timeout": str(Path("/usr/bin/timeout").resolve()),
                  "libc": "/usr/lib/x86_64-linux-gnu/libc.so.6",
                  "libm": "/usr/lib/x86_64-linux-gnu/libm.so.6",
                  "fenv_header": "/usr/include/x86_64-linux-gnu/bits/fenv.h"},
         "compiler_commit": old["compiler_commit"], "compiler_repository": old["repository"],
         "compiler_implementation_sha256": before_build["implementation_sha256"],
         "inputs": inputs, "input_bytes": sum(x["bytes"] for x in inputs),
         "pinned_platform_modules": sorted(modules),
         "generated_hia": text_pin, "source_text_generation": generation,
         "case_names": list(names), "case_statuses": statuses,
         "expected_public_exports": ["ip_bitlen64", "wsp_midpoint_cut26", "wsp_rank_aggregate"],
         "foreign_buffer_exports": [["wsp_midpoint_cut26", 1040], ["wsp_rank_aggregate", 10400]],
         "profile": "hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1",
         "full_return_abi": "u64(ROptr,u64,RWptr,u64,RWptr,u64)",
         "entry_caps": {"source_text": 0, "factory": 1, "reference": 40, "target": 40,
                        "cut_target": 24, "aggregate_target": 16, "external_helper": 0,
                        "assemble": 1, "verify": 3, "emit": 2, "compile": 1,
                        "linker_version": 1, "shared_link": 1, "ELF_load": 1,
                        "mmap": 120, "mprotect": 40, "close": 120, "fegetenv": 162, "fesetenv": 80},
         "reference_helper_each_cap": 4096, "reference_helper_total_cap": 8192,
         "reference_normalized_operand_bits_cap": 4096,
         "worker_file_limits": WORKER_LIMITS, "worker_output_cap": 8 << 20,
         "terminal_reserve_bytes": 262144, "parent_output_cap": 32 << 20,
         "parent_control_write_cap": 4 << 20, "stdout_stderr_each_cap": 131072,
         "resource_limits": {"CPU_soft": 30, "CPU_hard": 31, "aggregate_CPU": 30,
                            "AS": 1 << 30, "worker_FSIZE": 4 << 20, "parent_FSIZE": 32 << 20,
                            "NOFILE": 64, "CORE": 0, "worker_alarm": 40,
                            "parent_child_watchdog": 45, "outer_timeout": 55,
                            "output_free_minimum": 64 << 20, "claim_free_minimum": 1 << 20},
         "complete_event_rows": 169,
         "real9093_q_range_qualified": False, "complete_planner_qualified": False,
         "full_machine_refinement_proved": False, "quality_admission": False,
         "production_admission": False, "live_MCP_supported": False,
         "actual_model_Actor_DP_training_calls": 0, "old_qualification_replays": 0}
    protocol = driver / "PROTOCOL_FROZEN.json"
    pp = write(protocol, p)
    argv = [p["host"]["timeout"], "--signal=KILL", "55s", python, "-I", "-S", "-B",
            str(driver / "launch_once.py"), str(protocol), pp["sha256"], str(execution)]
    request = {"schema": "hepta.midagg40.normal-request.v1", "key": KEY,
               "protocol_sha256": pp["sha256"], "argv": argv,
               "tool": "exec_command", "tool_request": {
                   "cmd": " ".join(shlex.quote(x) for x in argv), "workdir": "/",
                   "shell": "/bin/bash", "login": False, "yield_time_ms": 1000,
                   "max_output_tokens": 4000}, "automatic_retry": False}
    rp = write(driver / "REQUEST_FROZEN.json", request)
    diff = "".join(difflib.unified_diff(
        (ROOT / "retained_source_v1/source/layout.py").read_text().splitlines(True),
        (ROOT / "source/layout.py").read_text().splitlines(True),
        fromfile="v1/source/layout.py", tofile="v2/source/layout.py"))
    with (ROOT / "V1_TO_V2_EXTENT_ONLY.patch").open("x") as f:
        f.write(diff)
    os.chmod(ROOT / "V1_TO_V2_EXTENT_ONLY.patch", 0o600)
    ready = {"schema": "hepta.midagg40.ready.v1", "status": "FROZEN_AWAITING_ROOT_ADMISSION",
             "key": KEY, "protocol": dict(path=str(protocol), **pp),
             "request": dict(path=str(driver / "REQUEST_FROZEN.json"), **rp),
             "input_count": len(inputs), "input_bytes": p["input_bytes"],
             "compiler_files": 99, "compiler_bytes": 2224700,
             "source_text_completed": 1, "compiler_fixture_reference_native_completed": 0,
             "claim_absent": True, "execution_absent": True,
             "free_bytes_at_metadata_freeze":
                 os.statvfs(ROOT).f_bavail * os.statvfs(ROOT).f_frsize,
             "worker_file_cap_sum": sum(WORKER_LIMITS.values()),
             "preparation_Library_receipt": "post-freeze real save; never prefilled as success"}
    write(ROOT / "READY.json", ready)
    print(json.dumps(ready, sort_keys=True))


if __name__ == "__main__":
    main()
