# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One new HTTP Q147 byte trial under the unchanged qualified Linux process owner."""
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
GATES = {
    'actual_roundtrip_and_mandatory_inverse_verified',
    'all_four_original_input_files_unchanged',
    'cold_recovery_preserves_complete_candidate_and_original_inverse',
    'different_authenticated_credential_cannot_read_or_restore',
    'durable_trial_bound_to_current_credential_and_policy',
    'independent_all196_words_and_b49_unchanged',
    'independent_nonhead_and_exact147_radius',
    'negative_owner_did_not_change_inverse_or_intent',
    'original_source_and_nonzero_frozen_words_bound',
    'original_whole_gzip_inverse_is_bitexact',
    'prepare_grants_no_plan_publication_or_adoption',
    'real_middleware_rejects_missing_and_wrong_credentials',
    'research_proposal_never_promoted_to_verified_plan_or_quality',
    'same_credential_cold_recovery_is_immutable_and_source_absent',
    'source_owner_is_actual_verified_http_credential',
    'three_controllers_sequentially_killed_and_actually_reaped',
    'unauthenticated_and_old_token_rejected_after_reconfiguration',
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, expected=None, cap=128 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= cap:
            raise ValueError("bounded regular complete input")
        raw = stream.read(cap + 1)
        after = os.fstat(stream.fileno())
    identity = lambda row: (row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns, row.st_ctime_ns)
    if len(raw) != before.st_size or identity(before) != identity(after) or (expected is not None and sha(raw) != expected):
        raise ValueError("complete input identity")
    return raw


def load(path, name, expected):
    read(path, expected)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if Path(module.__file__).resolve() != Path(path).resolve():
        raise ValueError("bound module origin")
    return module


def process_wall_upper():
    # Linux starttime is truncated to clock ticks. Add one tick conservatively.
    fields = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()
    ticks = os.sysconf("SC_CLK_TCK")
    start_ticks = int(fields[19])
    if type(ticks) is not int or not 0 < ticks <= 1000000 or start_ticks < 0:
        raise ValueError("kernel process start clock")
    value = time.clock_gettime(time.CLOCK_BOOTTIME) - start_ticks / ticks + 1 / ticks
    if not math.isfinite(value) or value < 0:
        raise ValueError("observed complete process wall")
    return value


def qualified(process, result):
    finite = lambda value: type(value) in (int, float) and math.isfinite(value) and value >= 0
    valid_owner = (process.get("terminal") == "SUCCEEDED" and process.get("child_exit_code") == 0
        and process.get("child_signal") is None and process.get("child_reaped") is True
        and process.get("cleanup_certain") is True and process.get("process_group_terminated") is True
        and process.get("scientific_cost_complete") is True
        and finite(process.get("scientific_cpu_seconds")) and process["scientific_cpu_seconds"] <= 60)
    if type(result) is not dict:
        return False
    gates = result.get("gates", {})
    valid_result = (result.get("all_pass") is True and type(gates) is dict and set(gates) == GATES
        and all(value is True for value in gates.values()) and result.get("actual_roundtrip_submissions") == 1
        and result.get("completed_trial_receipt_observed") is True
        and result.get("source_to_verified_plan_executed") is False
        and result.get("scientific_quality_remeasured") is False and result.get("production_promotion") is False
        and result.get("mid_transaction_process_crash_exercised") is False
        and result.get("native_verified_plan_consumed") is False
        and result.get("original_stdio_attempt_reused_or_migrated") is False
        and result.get("cleanup_certain") is True
        and all(type(result.get(name)) is int and result[name] == 0 for name in (
            "hidden_forwards", "head_forwards", "graph_constructions", "dp_calls",
            "neural_gradients", "optimizer_calls", "new_candidate_selection")))
    return valid_owner and valid_result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("request"); parser.add_argument("request_sha256"); parser.add_argument("owner_protocol_sha256")
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    protocol = json.loads(read(here / "OWNER_PROTOCOL.json", args.owner_protocol_sha256, 65536))
    if protocol["status"] != "SEALED_FOR_ONE_HTTP_TRIAL":
        raise ValueError("unsealed byte owner")
    for name, expected in protocol["local_sources"].items():
        read(here / name, expected, 131072)
    request = json.loads(read(args.request, args.request_sha256, 65536))
    required = {"schema", "owned_root", "original_root", "original_result_zip",
        "process", "program", "protocol", "http_helper", "runtime", "profile"}
    if set(request) != required or request["schema"] != "hepta.q147.real-http-owned-request.v1":
        raise ValueError("fixed byte request")
    for name in ("process", "program", "protocol", "http_helper", "runtime", "profile"):
        item = request[name]
        if set(item) != {"path", "sha256"} or item["sha256"] != protocol["pins"][name]:
            raise ValueError("fixed request pin " + name)
        read(item["path"], item["sha256"])
    if request["process"]["sha256"] != PROCESS_SHA:
        raise ValueError("unchanged qualified process implementation")
    profile = json.loads(read(request["profile"]["path"], request["profile"]["sha256"], 65536))
    if Path("/proc/sys/kernel/random/boot_id").read_text().strip() != profile["boot_id"]:
        raise ValueError("qualified boot changed")
    executable = Path(sys.executable)
    if not executable.is_absolute():
        raise ValueError("absolute interpreter invocation")
    read(executable.resolve(strict=True), profile["numeric_capsule"]["python_executable_sha256"])
    # Preserve invocation through the original venv; resolving is only for the ELF check.
    inherited = resource.getrlimit(resource.RLIMIT_CPU)
    if inherited[1] != resource.RLIM_INFINITY and inherited[1] < 485:
        raise ValueError("qualified supervisor requires inherited hard CPU >=485 before entry lowers to60/65")
    if process_wall_upper() >= 10:
        raise TimeoutError("no fresh owned-entry reserve")
    module = load(request["process"]["path"], "_q147_qualified_process", PROCESS_SHA)
    archive = load(here / "http_artifacts.py", "_q147_byte_artifacts",
                   protocol["local_sources"]["http_artifacts.py"])
    provenance = dict(schema="hepta.q147.http-owned-launch.v1", request_sha256=args.request_sha256,
        owner_protocol_sha256=args.owner_protocol_sha256, trial_protocol_sha256=request["protocol"]["sha256"],
        runtime_elf_sha256=request["runtime"]["sha256"], original_source_read_only=True,
        helper_cpu_envelope="Unchanged480/485 supervisor; entry lowers60/65; complete actual CPU gate60",
        actual_scope=protocol["scope"])
    launch, process = module.supervise(
        [str(executable), "-B", str(here / "http_entry.py"), args.request,
         args.request_sha256, args.owner_protocol_sha256],
        request["owned_root"], provenance, environment=dict(os.environ),
        run_wall=155, cleanup_wall=15)
    result = result_pin = summary_pin = archive_check = whole = None
    error = None

    def budget():
        own = resource.getrusage(resource.RUSAGE_SELF)
        child = process.get("scientific_cpu_seconds")
        total = None if child is None else own.ru_utime + own.ru_stime + child
        wall = process_wall_upper()
        if total is None or total > 60 or wall > 180:
            raise TimeoutError("complete byte owner CPU/wall gate")
        return dict(cpu_seconds=total, wall_seconds_upper=wall,
            scope="Cumulative owner CPU plus actually waited complete child group; kernel process-start ticks include interpreter and imports, plus one conservative tick.")

    try:
        if process.get("child_reaped") is not True or process.get("cleanup_certain") is not True:
            raise ValueError("unknown child group: no artifact readback")
        raw = read(Path(request["owned_root"]) / "attempt/RESULT.json", cap=65536)
        result = json.loads(raw); result_pin = dict(bytes=len(raw), sha256=sha(raw))
        if result["protocol_sha256"] != request["protocol"]["sha256"] or result["runtime_sha256"] != request["runtime"]["sha256"]:
            raise ValueError("actual result source binding")
        summary_raw = read(Path(request["owned_root"]) / "SUMMARY.json", cap=65536)
        summary = json.loads(summary_raw); summary_pin = dict(bytes=len(summary_raw), sha256=sha(summary_raw))
        if summary["protocol_sha256"] != request["protocol"]["sha256"] or summary["members"]["attempt/RESULT.json"] != result_pin:
            raise ValueError("archived actual result identity")
        archive_check = archive.verify(request["owned_root"], summary, budget)
        whole = budget()
    except BaseException as exc:
        error = dict(type=type(exc).__name__, message_sha256=sha(str(exc).encode()))
    passed = qualified(process, result) and archive_check is not None and error is None and whole is not None
    own = resource.getrusage(resource.RUSAGE_SELF)
    final = dict(schema="hepta.q147.real-http-owner-final.v1", request_sha256=args.request_sha256,
        owner_protocol_sha256=args.owner_protocol_sha256, trial_protocol_sha256=request["protocol"]["sha256"],
        runtime_elf_sha256=request["runtime"]["sha256"], original_process_result=process,
        actual_result=result_pin, private_summary=summary_pin, archive_crosscheck=archive_check,
        owned_chain_qualified=passed, original_checkpoint_trial_qualified=passed and protocol["scope"] == "ORIGINAL_FROZEN_FIT11_HTTP",
        error=error, whole_cost=whole, owner_cpu_cumulative=own.ru_utime + own.ru_stime,
        private_root_preserved=True, no_automatic_retry=True, live_model_mutations=0,
        native_verified_plan_consumed=False, quality_verified=False, production_promotion=False,
        qualification_requires="Same original official h terminal exit0, immutable request/source and complete private archive; this Boolean alone does not qualify a trial.")
    module.write(Path(request["owned_root"]) / "HTTP_OWNER_FINAL.json", final)
    if passed:
        budget()
    print(json.dumps(dict(owned_chain_qualified=passed,
        original_checkpoint_trial_qualified=final["original_checkpoint_trial_qualified"],
        actual_result=result_pin), sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
