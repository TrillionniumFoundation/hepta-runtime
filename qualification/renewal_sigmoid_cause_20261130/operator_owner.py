# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One source-bound operator diagnostic under the unchanged Linux group owner."""
import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import resource
import stat
import sys
import time

PROCESS_SHA = "8757bcae47d800b077085b07a9d053e4231071c062ca97b44ef2c2e3c1206d9a"
CAUSAL = {
    "complete_numpy_six_sha_equals_original_python", "complete_numpy_six_sha_equals_original_bank",
    "complete_native_six_equals_old_native_words", "original_first_numpy_word_reproduced",
    "original_first_native_word_reproduced", "all_raw_clip_negative_words_equal",
    "math_exp_equals_native_exp_all_rows", "numpy_exp_and_native_exp_differ",
    "numpy_native_terminal_differ", "numpy_using_native_exp_equals_native_all_downstream",
    "native_using_numpy_exp_equals_numpy_all_downstream", "original_full_terminal_difference_count_reproduced",
}
NUMERIC = {
    "complete_original_source_admitted", "whole_original_vector_and_state_order",
    "original_numeric_capsule_unchanged", "actual_numpy_extension_bound",
    "native_scalar_exp_dynamic_import_bound", "actual_parent_library_files_unchanged",
    "actual_native_library_files_equal_parent",
}
PINNED_REQUEST = ("process", "program", "protocol", "profile", "numeric_reader",
                  "native", "native_dynsym", "native_dynamic")
ORIGINAL_SCOPE = "ORIGINAL_FIXED_FIT11_GEN0_OPERATOR_ONLY"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, expected=None, cap=16 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= cap:
            raise ValueError("bounded complete regular owner input")
        raw = stream.read(cap + 1)
        after = os.fstat(stream.fileno())
    identity = lambda row: (row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns, row.st_ctime_ns)
    if len(raw) != before.st_size or identity(before) != identity(after):
        raise ValueError("complete owner input changed")
    if expected is not None and sha(raw) != expected:
        raise ValueError("complete owner input pin")
    return raw


def load(path, name, expected):
    read(path, expected, 131072)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    if Path(module.__file__).resolve() != Path(path).resolve():
        raise ValueError("authenticated module origin")
    return module


def process_wall_upper():
    fields = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()
    ticks = os.sysconf("SC_CLK_TCK")
    start = int(fields[19])
    if type(ticks) is not int or not 0 < ticks <= 1000000 or start < 0:
        raise ValueError("observed kernel start clock")
    value = time.clock_gettime(time.CLOCK_BOOTTIME) - start / ticks + 1 / ticks
    if not math.isfinite(value) or value < 0:
        raise ValueError("observed complete process wall")
    return value


def complete_diagnostic(process, result):
    finite = lambda value: type(value) in (int, float) and math.isfinite(value) and value >= 0
    owned = (process.get("terminal") == "SUCCEEDED" and process.get("child_exit_code") == 0
        and process.get("child_signal") is None and process.get("child_reaped") is True
        and process.get("cleanup_certain") is True and process.get("process_group_terminated") is True
        and process.get("scientific_cost_complete") is True
        and finite(process.get("scientific_cpu_seconds")) and process["scientific_cpu_seconds"] <= 20)
    if type(result) is not dict:
        return False
    gates, numeric, work = [result.get(name, {}) for name in ("causal_gates", "source_and_numeric_gates", "work")]
    bounded_work = dict(numpy_exp_vector_calls_attempted=1, numpy_exp_vector_calls_completed=1,
        numpy_exp_attempted_words=437, numpy_exp_completed_words=437,
        math_exp_attempted_words=437, math_exp_completed_words=437, native_exp_completed_words=437)
    arithmetic = (type(gates) is dict and set(gates) == CAUSAL and all(type(v) is bool for v in gates.values())
        and type(numeric) is dict and set(numeric) == NUMERIC and all(v is True for v in numeric.values()))
    fixed = (result.get("complete_diagnostic") is True and result.get("cleanup_certain") is True
        and result.get("native_child_launch_attempts") == 1 and result.get("svml_invocation_proved") is False
        and result.get("quality_claim") is False and result.get("source_to_verified_plan_granted") is False
        and result.get("production_promotion") is False
        and all(type(result.get(name)) is int and result[name] == 0 for name in (
            "hidden_forwards", "head_forwards", "graph_constructions", "dp_calls",
            "gradients", "optimizers", "weight_edits"))
        and all(type(work.get(name)) is int and work[name] == count for name, count in bounded_work.items()))
    return owned and arithmetic and fixed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("request"); parser.add_argument("request_sha256"); parser.add_argument("owner_protocol_sha256")
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    protocol = json.loads(read(here / "OPERATOR_OWNER_PROTOCOL.json", args.owner_protocol_sha256, 65536))
    if protocol["status"] != "SEALED_FOR_ONE_OPERATOR_DIAGNOSTIC":
        raise ValueError("unsealed operator owner")
    if protocol["scope"] not in (ORIGINAL_SCOPE, "MANUFACTURED_OWNER_API_CONTROL"):
        raise ValueError("fixed owner qualification scope")
    for name, expected in protocol["local_sources"].items():
        read(here / name, expected, 131072)
    request = json.loads(read(args.request, args.request_sha256, 65536))
    required = {"schema", "owned_root", "original_root", "fma_archive", *PINNED_REQUEST}
    if set(request) != required or request["schema"] != "hepta.sigmoid.owned-request.v1":
        raise ValueError("fixed operator request")
    for name in PINNED_REQUEST:
        item = request[name]
        if set(item) != {"path", "sha256"} or item["sha256"] != protocol["pins"][name]:
            raise ValueError("fixed operator request pin " + name)
        read(item["path"], item["sha256"])
    if request["process"]["sha256"] != PROCESS_SHA:
        raise ValueError("unchanged qualified supervisor")
    profile = json.loads(read(request["profile"]["path"], request["profile"]["sha256"], 65536))
    if Path("/proc/sys/kernel/random/boot_id").read_text().strip() != profile["boot_id"]:
        raise ValueError("bound numeric boot changed")
    executable = Path(sys.executable)
    if not executable.is_absolute():
        raise ValueError("absolute original interpreter invocation")
    read(executable.resolve(strict=True), profile["numeric_capsule"]["python_executable_sha256"])
    inherited = resource.getrlimit(resource.RLIMIT_CPU)
    if inherited[1] != resource.RLIM_INFINITY and inherited[1] < 485:
        raise ValueError("qualified supervisor requires inherited hard CPU >=485 before entry lowers20/25")
    if process_wall_upper() >= 5:
        raise TimeoutError("no initial operator owner reserve")
    process_module = load(request["process"]["path"], "_operator_qualified_process", PROCESS_SHA)
    archive = load(here / "operator_artifacts.py", "_operator_owner_archive",
                   protocol["local_sources"]["operator_artifacts.py"])
    provenance = dict(schema="hepta.sigmoid.owned-launch.v1", request_sha256=args.request_sha256,
        owner_protocol_sha256=args.owner_protocol_sha256, study_protocol_sha256=request["protocol"]["sha256"],
        native_elf_sha256=request["native"]["sha256"], scope=protocol["scope"],
        no_original_model_operations=True,
        helper_cpu_envelope="Unchanged480/485 supervisor; entry lowers20/25; whole actual CPU gate20")
    launch, process = process_module.supervise(
        [str(executable), "-B", str(here / "operator_entry.py"), args.request,
         args.request_sha256, args.owner_protocol_sha256],
        request["owned_root"], provenance, environment=dict(os.environ), run_wall=45, cleanup_wall=5)
    result = result_pin = summary_pin = archive_check = whole = None
    error = None

    def budget():
        own = resource.getrusage(resource.RUSAGE_SELF)
        child = process.get("scientific_cpu_seconds")
        total = None if child is None else own.ru_utime + own.ru_stime + child
        wall = process_wall_upper()
        if total is None or total > 20 or wall > 60:
            raise TimeoutError("complete operator owner CPU/wall gate")
        return dict(cpu_seconds=total, wall_seconds_upper=wall,
            scope="Cumulative owner CPU plus actual complete waited group, including native child; kernel process-start wall includes interpreter/imports plus one conservative tick.")

    try:
        if process.get("child_reaped") is not True or process.get("cleanup_certain") is not True:
            raise ValueError("unknown writer group: no artifact traversal")
        raw = read(Path(request["owned_root"]) / "attempt/RESULT.json", cap=65536)
        result = json.loads(raw); result_pin = dict(bytes=len(raw), sha256=sha(raw))
        if result["protocol_sha256"] != request["protocol"]["sha256"] or result["scope"] != protocol["scope"]:
            raise ValueError("actual result protocol and data scope")
        summary_raw = read(Path(request["owned_root"]) / "SUMMARY.json", cap=65536)
        summary = json.loads(summary_raw); summary_pin = dict(bytes=len(summary_raw), sha256=sha(summary_raw))
        if summary["protocol_sha256"] != request["protocol"]["sha256"] or summary["members"]["attempt/RESULT.json"] != result_pin:
            raise ValueError("complete actual result archive binding")
        archive_check = archive.verify(request["owned_root"], summary, budget)
        whole = budget()
    except BaseException as exc:
        error = dict(type=type(exc).__name__, message_sha256=sha(str(exc).encode()))
    diagnostic = complete_diagnostic(process, result) and error is None and whole is not None and archive_check is not None
    cause = bool(diagnostic and result["causal_arithmetic_gates_passed"] is True
                 and all(result["causal_gates"][name] is True for name in CAUSAL))
    original = protocol["scope"] == ORIGINAL_SCOPE
    own = resource.getrusage(resource.RUSAGE_SELF)
    final = dict(schema="hepta.sigmoid.owned-final.v1", request_sha256=args.request_sha256,
        owner_protocol_sha256=args.owner_protocol_sha256, study_protocol_sha256=request["protocol"]["sha256"],
        native_elf_sha256=request["native"]["sha256"], scope=protocol["scope"],
        original_process_result=process, actual_result=result_pin, private_summary=summary_pin,
        archive_crosscheck=archive_check, owned_diagnostic_qualified=diagnostic,
        arithmetic_cause_qualified=cause, original_operator_cause_qualified=original and cause,
        original_complete_diagnostic_qualified=original and diagnostic, error=error, whole_cost=whole,
        owner_cpu_cumulative=own.ru_utime + own.ru_stime, no_automatic_retry=True,
        original_five_parent_strict_gate="0/5_UNCHANGED", svml_invocation_proved=False,
        quality_verified=False, production_promotion=False,
        qualification_requires="Same original official h terminal exit0 and complete immutable source/input/private archive. This receipt Boolean alone cannot qualify an original study.")
    process_module.write(Path(request["owned_root"]) / "OPERATOR_OWNER_FINAL.json", final)
    if diagnostic:
        budget()
    print(json.dumps(dict(owned_diagnostic_qualified=diagnostic,
        original_operator_cause_qualified=original and cause, actual_result=result_pin), sort_keys=True))
    return 0 if diagnostic else 1


if __name__ == "__main__":
    raise SystemExit(main())
