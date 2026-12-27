"""Head196 lifecycle groups for the HIA backend and unchanged host recovery layer."""
import argparse
import hashlib
import json
import os
import platform
import resource
import selectors
import signal
import subprocess
import sys
import time
from pathlib import Path

from hia_backend import HiaBackend, INPUT_PINS, NativePatchRejected, load_inputs
from transaction_recovery import RecoveryStore, encoded, identity, need

GROUPS = ("normal_hia_rejection", "published_exception_paths", "sigkill_publication_window_restart",
          "expected_mismatch_before_publication", "replacement_nan_before_publication", "legacy147_lengths_before_publication")


class InjectedFault(RuntimeError):
    pass


def write_new(path, data, mode=0o600):
    if not isinstance(data, bytes):
        data = encoded(data)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, mode)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            need(n > 0, "short evidence write")
            view = view[n:]
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def ready(value):
    print(json.dumps(value, sort_keys=True), flush=True)


def worker(args):
    if args.worker == "recover":
        # The fresh worker receives only the private transaction directory.
        with RecoveryStore(args.case) as store:
            result = store.recover()
        ready(result)
        return
    if args.worker == "crash":
        with RecoveryStore(args.case) as store:
            with HiaBackend(args.inputs, store) as backend:
                store.initialize(backend.parent)

                def pause():
                    need(store.active() == backend.candidate
                         and store.journal()["phase"] == "prepared", "real crash window")
                    ready({"phase": "candidate_active_journal_prepared",
                           "transaction_id": store.journal()["transaction_id"],
                           "active": identity(store.active()), "parameter_calls": backend.parameter.calls,
                           "quality_calls": backend.quality_calls,
                           "native_binding": identity(store.read("HIA_BINDING.private.json"))})
                    need(sys.stdin.buffer.read(1) == b"G", "owned child must be killed before continuing")

                with backend.trial(after_active_replace=pause):
                    raise RuntimeError("crash worker unexpectedly continued")
        return
    raise ValueError("unknown worker mode")


def wait_ready(proc, seconds=10):
    selector = selectors.DefaultSelector()
    selector.register(proc.stdout, selectors.EVENT_READ)
    end, data = time.monotonic() + seconds, b""
    try:
        while time.monotonic() < end:
            for key, _ in selector.select(min(.05, max(0, end - time.monotonic()))):
                chunk = os.read(key.fileobj.fileno(), 4096)
                need(bool(chunk), "owned worker EOF before ready")
                data += chunk
                need(len(data) <= 8192, "bounded readiness message")
                if b"\n" in data:
                    first, rest = data.split(b"\n", 1)
                    need(not rest, "one readiness line")
                    return json.loads(first)
        raise TimeoutError("owned crash worker readiness timeout")
    finally:
        selector.close()


def source_pins():
    names = ("hia_backend.py", "qualify_durable_cycle.py", "run_with_cost.py",
             "transaction_recovery.py", "native_parameter_transaction.py", "native_quality.py",
             "quality_gate.py", "quality_packet.py", "prepare_quality_packets.py")
    return {name: identity(Path(__file__).with_name(name).read_bytes()) for name in names}


def verify_source_dependencies():
    data = json.loads(Path(__file__).with_name("FROZEN_DEPENDENCIES.json").read_bytes())
    for name, pin in data["files"].items():
        if not name.startswith("inputs/"):
            need(identity(Path(__file__).with_name(name).read_bytes()) == pin, "frozen dependency " + name)


def call_summary(case):
    files = sorted(case.glob("HIA_CALL_*.private.json"))
    rows = []
    for path in files:
        data = path.read_bytes()
        row = json.loads(data)
        public = {k: row[k] for k in ("sequence", "operation", "native_sha256", "native_symbol")}
        public["receipt"] = {"file": path.name, **identity(data)}
        for key in ("packed_status", "abi_status", "core_status", "native_mask",
                    "input_artifact", "output_artifact", "law", "external_statistical_validity_verified",
                    "deployment_authorized"):
            if key in row:
                public[key] = row[key]
        rows.append(public)
    return rows


def final_state(case, parent, published):
    with RecoveryStore(case) as store:
        active = store.active()
        need(active == parent, "complete parent bytes at end")
        need(all(active[640+8*i:648+8*i] == parent[640+8*i:648+8*i] for i in range(196)),
             "all 196 F64 words restored")
        journal = store.journal()
        if published:
            need(journal["phase"] == "rolled_back", "durable rolled-back phase")
            need(store.verified("parent", journal) == parent, "verified parent snapshot")
            events_raw = store.read("EVENTS.jsonl")
            events = [json.loads(line) for line in events_raw.splitlines()]
            need(all(row.get("transaction_id") == journal["transaction_id"] for row in events),
                 "event history belongs to this exact journal transaction")
            binding_raw = store.read("HIA_BINDING.private.json")
            binding = json.loads(binding_raw)
            need(binding["transaction_id"] == journal["transaction_id"], "native binding owns journal")
            forward_raw = store.read(binding["forward_native_receipt"]["file"])
            need(identity(forward_raw) == {k: binding["forward_native_receipt"][k] for k in ("bytes", "sha256")},
                 "bound forward receipt exact")
            forward = json.loads(forward_raw)
            need(forward["adapter_invocation_id"] == binding["adapter_invocation_id"]
                 and forward["operation"] == "forward" and forward["packed_status"] == 0
                 and forward["output_artifact"] == {k: journal["candidate"][k] for k in ("bytes", "sha256")},
                 "actual HIA output bound to published candidate")
            return {"final_active": identity(active), "all_2208_parent_bytes_equal": True,
                    "all_196_F64_parent_words_equal": True, "journal_phase": journal["phase"],
                    "journal_identity": identity(store.read("JOURNAL.json")),
                    "native_binding_identity": identity(binding_raw), "events_identity": identity(events_raw),
                    "events": [row["event"] for row in events], "journal_ownership_verified": True,
                    "parent_snapshot_mode": "0400"}
        need(journal is None and store.read("EVENTS.jsonl", missing=True) is None,
             "prepublication rejection must not start a transaction")
        need(not list(case.glob("*.snapshot")), "no snapshots prepared on native rejection")
        return {"final_active": identity(active), "all_2208_parent_bytes_equal": True,
                "all_196_F64_parent_words_equal": True, "journal_phase": None,
                "prepared_snapshot_count": 0, "transaction_started": False}


def regular_case(name, case, inputs, parent):
    case.mkdir(mode=0o700)
    start, cpu = time.monotonic(), time.process_time()
    error = None
    with RecoveryStore(case) as store:
        with HiaBackend(inputs, store) as backend:
            store.initialize(parent)
            try:
                with backend.trial():
                    need(store.active() == backend.candidate
                         and store.journal()["phase"] == "published", "candidate actually published")
                    if name == "exception_after_publication":
                        raise InjectedFault("controlled fault after durable candidate publication")
                    mask = backend.evaluate()
                    need(mask == {law:packet["expected_mask"] for law,packet in backend.observations.items()} and all(x != 0 for x in mask.values()), "actual registered HIA numerical reject masks")
                    if name == "native_inverse_rejected":
                        bad = bytearray(backend.candidate[640:])
                        bad[195*8] ^= 1
                        backend._apply("inverse", store.active(), bytes(bad), parent[640:], parent)
                        raise RuntimeError("bad native inverse unexpectedly succeeded")
                    native_parent = backend.restore_and_readback()
                    if name == "exception_after_inverse_before_publication":
                        raise InjectedFault("controlled fault after native inverse before host publication")
                    restored = store.recover(provided_parent=native_parent)
                    need(restored["backend"] == "provided_exact_parent" and restored["active_changed"],
                         "HIA inverse bytes published by host recovery")
            except (InjectedFault, NativePatchRejected) as ex:
                error = {"type": type(ex).__name__, "message": str(ex)}
            if name == "normal_hia_rejection":
                need(error is None and backend.parameter.calls == 2 and backend.quality_calls == 2,
                     "normal exact HIA call counts")
                need(any(r["backend"] == "provided_exact_parent" for r in store.recoveries),
                     "normal recovery uses native inverse")
            else:
                if name == "exception_after_publication":
                    need(error == {"type": "InjectedFault", "message": "controlled fault after durable candidate publication"}, "controlled publication exception")
                    need(backend.parameter.calls == 1 and backend.quality_calls == 0, "publication exception call counts")
                elif name == "native_inverse_rejected":
                    need(error == {"type": "NativePatchRejected", "message": "HIA inverse rejected: packed status 2"}, "actual inverse native rejection")
                    need(backend.parameter.calls == 2 and backend.quality_calls == 2, "inverse rejection call counts")
                elif name == "exception_after_inverse_before_publication":
                    need(error == {"type": "InjectedFault", "message": "controlled fault after native inverse before host publication"}, "inverse-publication window exception")
                    need(backend.parameter.calls == 2 and backend.quality_calls == 2, "inverse-publication exception call counts")
                else:
                    raise ValueError("unknown post-publication case")
                need(any(r["backend"] == "host_snapshot" and r["active_changed"] for r in store.recoveries),
                     "published exception invokes host snapshot recovery")
            recoveries = list(store.recoveries)
            counts = {"parameter": backend.parameter.calls, "quality": backend.quality_calls}
    return {"case": name, "passed": True, "candidate_was_published": True,
            "native_calls": counts, "injected_error": error, "recoveries": recoveries,
            **final_state(case, parent, True), "calls": call_summary(case),
            "CPU_self_seconds": time.process_time() - cpu, "wall_seconds": time.monotonic() - start}


def crash_case(case, inputs, parent, candidate):
    case.mkdir(mode=0o700)
    start, cpu = time.monotonic(), time.process_time()
    command = [sys.executable, str(Path(__file__).resolve()), "--worker", "crash",
               "--case", str(case), "--inputs", str(inputs)]
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, cwd=case)
    try:
        message = wait_ready(proc)
        need(message["phase"] == "candidate_active_journal_prepared"
             and message["parameter_calls"] == 1 and message["quality_calls"] == 0,
             "real native forward completed before crash")
        proc.kill()
        code = proc.wait(timeout=5)
        need(code == -signal.SIGKILL, "actual owned trial child SIGKILL")
        stdout, stderr = proc.communicate(timeout=5)
        need(not stdout and not stderr, "no unexpected crash worker output")
        need((case / "ACTIVE.safetensors").read_bytes() == candidate, "candidate persisted after process death")
        journal_raw = (case / "JOURNAL.json").read_bytes()
        journal = json.loads(journal_raw)
        need(journal["phase"] == "prepared" and journal["transaction_id"] == message["transaction_id"],
             "durable prepared journal belongs to killed trial")
        write_new(case / "AFTER_SIGKILL.private.json",
                  {"owned_child_exit": code, "ready": message, "journal": journal,
                   "active": identity((case / "ACTIVE.safetensors").read_bytes())})
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                pipe.close()
    command = [sys.executable, str(Path(__file__).resolve()), "--worker", "recover", "--case", str(case)]
    completed = subprocess.run(command, capture_output=True, timeout=10, check=False, cwd=case)
    need(completed.returncode == 0 and not completed.stderr, "fresh process recovery")
    recovery = json.loads(completed.stdout)
    need(recovery["backend"] == "host_snapshot" and recovery["previous_phase"] == "prepared"
         and recovery["active_changed"], "fresh recovery uses only durable snapshots/journal")
    write_new(case / "RESTART_RECOVERY.private.json", recovery)
    return {"case": "sigkill_publication_window_restart", "passed": True,
            "candidate_was_published": True, "owned_child_signal_exit": code,
            "phase_after_crash": "prepared", "restart_recovery": recovery,
            "new_recovery_process": True, "recovery_worker_received_fixture_or_ELF_paths": False,
            "native_calls": {"parameter": 1, "quality": 0},
            **final_state(case, parent, True), "calls": call_summary(case),
            "CPU_self_seconds": time.process_time() - cpu, "wall_seconds": time.monotonic() - start}


def invalid_case(mode, case, inputs, parent):
    case.mkdir(mode=0o700)
    start, cpu = time.monotonic(), time.process_time()
    with RecoveryStore(case) as store:
        with HiaBackend(inputs, store) as backend:
            store.initialize(parent)
            before = os.stat(case / "ACTIVE.safetensors")
            expected, replacement = bytearray(parent[640:]), bytearray(backend.candidate[640:])
            source = None
            if mode == "expected_mismatch":
                expected[195*8] ^= 1
                expected_status = 2
            elif mode == "replacement_nan":
                replacement[195*8:196*8] = (0x7ff8000000000001).to_bytes(8, "little")
                expected_status = 3
            elif mode == "legacy147_artifact":
                source = (inputs / "LEGACY147_PARENT.safetensors").read_bytes()
                need(len(source) == 1656, "actual retained legacy typed artifact length")
                expected_status = 1
            elif mode == "legacy147_expected":
                expected = expected[:1176]
                expected_status = 1
            elif mode == "legacy147_replacement":
                replacement = replacement[:1176]
                expected_status = 1
            else:
                raise ValueError("unknown prepublication case")
            caught = None
            try:
                with backend.trial(expected=bytes(expected), replacement=bytes(replacement), source=source):
                    raise RuntimeError("invalid native patch unexpectedly published")
            except NativePatchRejected as ex:
                caught = ex
            need(caught is not None and caught.packed_status == expected_status,
                 "actual expected native patch rejection")
            need(backend.parameter.calls == 1 and backend.quality_calls == 0, "prepublication call counts")
            need(store.active() == parent and store.journal() is None, "native rejection leaves active unchanged")
            after = os.stat(case / "ACTIVE.safetensors")
            unchanged = (before.st_ino, before.st_mtime_ns, before.st_size) == (after.st_ino, after.st_mtime_ns, after.st_size)
            need(unchanged, "rejected native patch must not rewrite active file")
    return {"case": "invalid_patch_before_publication/" + mode, "passed": True,
            "candidate_was_published": False, "rejected_coordinate": 195 if mode in ("expected_mismatch", "replacement_nan") else None,
            "native_packed_status": expected_status, "active_inode_mtime_size_unchanged": True,
            "native_calls": {"parameter": 1, "quality": 0},
            **final_state(case, parent, False), "calls": call_summary(case),
            "CPU_self_seconds": time.process_time() - cpu, "wall_seconds": time.monotonic() - start}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--worker", choices=("crash", "recover"))
    parser.add_argument("--case", type=Path)
    args = parser.parse_args()
    if args.worker:
        worker(args)
        return
    need(args.inputs is not None and args.out is not None, "inputs and fresh output required")
    start, cpu = time.monotonic(), time.process_time()
    child_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    args.inputs = args.inputs.resolve(strict=True)
    args.out = args.out.absolute()
    args.out.mkdir(mode=0o700)
    verify_source_dependencies()
    parent, candidate, observation, input_identities = load_inputs(args.inputs)
    pins = source_pins()
    protocol = {
        "schema": "hepta.wsp.hia-head196-durable-cycle-protocol.v1", "groups": list(GROUPS),
        "leaf_cases": 10, "expected_native_parameter_calls": 13, "expected_native_quality_calls": 6,
        "source_pins": pins, "inputs": input_identities, "registered_quality_expected_masks": {law:packet["expected_mask"] for law,packet in observation.items()},
        "journal_owner": "unchanged host failure_recovery_v1 RecoveryStore",
        "new_native_parameter_kernel": True, "previous_708_or_13_case_suites_repeated": False,
        "scope": "head196 isolated lifecycle bound to registered nine-arm joint-QP minus E6 pooled lower bounds; no quality reestimation",
        "external_statistical_validity_verified": False, "deployment_authorized": False,
        "frozen_unix_ns": time.time_ns(),
    }
    write_new(args.out / "PROTOCOL.public.json", protocol)
    results = []
    regular = ("normal_hia_rejection", "exception_after_publication", "native_inverse_rejected", "exception_after_inverse_before_publication")
    for index, name in enumerate(regular, 1):
        results.append(regular_case(name, args.out / f"{index:02d}_{name}", args.inputs, parent))
    results.append(crash_case(args.out / "05_sigkill_publication_window_restart", args.inputs, parent, candidate))
    for index, name in enumerate(("expected_mismatch", "replacement_nan", "legacy147_artifact", "legacy147_expected", "legacy147_replacement"), 6):
        results.append(invalid_case(name, args.out / f"{index:02d}_{name}", args.inputs, parent))
    # Inputs and the three reused source dependencies must remain byte-identical.
    need(load_inputs(args.inputs)[3] == input_identities, "input fixtures unchanged")
    need(source_pins() == pins, "executed sources unchanged")
    totals = {role: sum(r["native_calls"][role] for r in results) for role in ("parameter", "quality")}
    need(totals == {"parameter": 13, "quality": 6}, "exact new call count")
    need(sum(len(r["calls"]) for r in results) == 19, "every actual call has a durable receipt")
    child_after = resource.getrusage(resource.RUSAGE_CHILDREN)
    children_cpu = (child_after.ru_utime + child_after.ru_stime
                    - child_before.ru_utime - child_before.ru_stime)
    result = {
        "schema": "hepta.wsp.hia-head196-durable-cycle-result.v1", "status": "passed",
        "groups": 6, "leaf_cases": 10, "all_leaf_cases_passed": True,
        "native_calls": totals, "published_candidates": 5,
        "restored_by_native_inverse_and_host_publication": 1,
        "restored_by_host_snapshot": 4, "prepublication_native_rejections": 5,
        "inputs": input_identities, "source_pins": pins,
        "protocol": identity((args.out / "PROTOCOL.public.json").read_bytes()),
        "results": results, "external_statistical_validity_verified": False,
        "deployment_authorized": False, "whole_file_transaction_is_HIA": False,
        "environment": {"system": platform.system(), "machine": platform.machine(),
                        "python": platform.python_version(), "kernel": platform.release()},
        "CPU_self_seconds": time.process_time() - cpu, "CPU_waited_children_seconds": children_cpu,
        "wall_seconds": time.monotonic() - start,
        "cost_scope": "harness main including native calls, filesystem fsync/readback and waited crash/recovery workers; excludes harness imports, original kernel builds and old suites",
    }
    result["CPU_total_seconds"] = result["CPU_self_seconds"] + children_cpu
    write_new(args.out / "RESULT.public.json", result)
    ready({"status": "passed", "groups": 6, "leaf_cases": 10, "native_calls": totals,
           "result": identity((args.out / "RESULT.public.json").read_bytes())})


if __name__ == "__main__":
    main()
