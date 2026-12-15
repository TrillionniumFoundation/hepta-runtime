"""One frozen physical-head replay and inverse for two existing fit53 candidates.

Uses the retained HIA word_patch image. No compiler, model, solver, DP,
candidate optimization, adoption, Runtime Rust build, or CI is invoked.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import signal
import stat
import struct
import sys
import time

OUT_FIXED = Path("/workspace/scratch/51771058d29e/pending_sources/wsp_fair_native_head_application_v1/run_v1")
SOURCE_NAMES = ("run_once.py", "vendor/api.py", "vendor/contract.py", "vendor/fit53_adapter.py")
ARM_ORDER = ("LP", "PG")
HEAD_BYTES = 1568
Q_BYTES = 1176
MAX_NATIVE = 4
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
SCIENCE_WALL_SECONDS = 6
FINALIZATION_ALARM_SECONDS = 8
AS_BYTES = 128 * 1024 * 1024
CPU_SECONDS = 5
MIN_FREE_BYTES = 16 * 1024 * 1024
IMAGE_SHA = "a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225"
ENTRY = "wsp18_patch_f0"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(raw):
    return {"bytes": len(raw), "sha256": sha(raw)}

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")

def need(condition, message):
    if not condition:
        raise ValueError(message)

def parse(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    def bad(value):
        raise ValueError("nonfinite JSON constant")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)

def read_bound(path, expected, maximum):
    path = Path(path)
    need(path.is_absolute(), "absolute immutable input required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size <= maximum,
             "input must be a bounded regular file")
        pieces, remaining = [], maximum + 1
        while remaining:
            block = os.read(fd, min(1048576, remaining))
            if not block:
                break
            pieces.append(block)
            remaining -= len(block)
        raw = b"".join(pieces)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(all(getattr(before, k) == getattr(after, k) for k in fields),
             "input changed during read")
        need(len(raw) == before.st_size and len(raw) <= maximum, "input extent")
        if expected is not None:
            need(identity(raw) == expected, "input bytes/SHA mismatch: " + path.name)
        return raw
    finally:
        os.close(fd)

class Sink:
    def __init__(self, root):
        self.root = root
        self.total = 0
        self.files = {}

    def write(self, relative, raw):
        path = Path(relative)
        need(not path.is_absolute() and ".." not in path.parts, "output relative path")
        need(isinstance(raw, bytes) and len(raw) <= 4 * 1024 * 1024, "output file cap")
        need(self.total + len(raw) <= MAX_OUTPUT_BYTES, "total output cap")
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            raise
        self.total += len(raw)
        self.files[relative] = identity(raw)
        return self.files[relative]

    def document(self, relative, value):
        return self.write(relative, canonical(value) + b"\n")

class NativePatch:
    """Exact original three-buffer ABI; extra code retains full call evidence."""
    def __init__(self, image, sink, deadline):
        self.sink = sink
        self.deadline = deadline
        self.intents = 0
        self.attempts = 0
        self.returned = 0
        self.successful = 0
        self.calls = []
        self.active = None
        self.library = ctypes.CDLL(str(image))
        self.function = getattr(self.library, ENTRY)
        self.function.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        self.function.restype = ctypes.c_uint64

    def counts(self):
        return {"intent_upper_bound": self.intents, "ffi_attempts": self.attempts,
                "ffi_returns": self.returned, "successful_status": self.successful}

    def apply(self, label, base, patch):
        self.deadline()
        need(self.intents < MAX_NATIVE, "four-call budget")
        need(isinstance(base, bytes) and len(base) == HEAD_BYTES, "196-word base")
        need(isinstance(patch, bytes) and 0 < len(patch) <= 147 * 24
             and len(patch) % 24 == 0, "fixed Q-only patch extent")
        source = ctypes.create_string_buffer(base, len(base))
        program = ctypes.create_string_buffer(patch, len(patch))
        output = ctypes.create_string_buffer(b"\xa5" * len(base), len(base))
        before = (source.raw, program.raw, output.raw)
        prefix = "private/calls/" + label
        self.sink.write(prefix + "/BASE_BEFORE.bin", before[0])
        self.sink.write(prefix + "/PATCH_BEFORE.bin", before[1])
        self.intents += 1
        self.sink.document(prefix + "/INTENT.json", {
            "call_ordinal": self.intents, "label": label,
            "base": identity(base), "patch": identity(patch),
            "expected_output_bytes": HEAD_BYTES, "native_return_observed": False,
            "no_retry": True})
        self.active = (label, source, program, output)
        self.attempts += 1
        status = int(self.function(source, len(base), program, len(patch),
                                   output, len(base)))
        self.returned += 1
        after = (source.raw, program.raw, output.raw)
        record = {"label": label, "ordinal": self.intents, "status": status,
                  "status_hex": hex(status), "base_before": identity(before[0]),
                  "patch_before": identity(before[1]), "base_after": identity(after[0]),
                  "patch_after": identity(after[1]), "output": identity(after[2]),
                  "readonly_inputs_unchanged": after[:2] == before[:2],
                  "refusal_output_unchanged": after[2] == before[2] if status != HEAD_BYTES else None}
        self.calls.append(record)
        self.sink.write(prefix + "/BASE_AFTER.bin", after[0])
        self.sink.write(prefix + "/PATCH_AFTER.bin", after[1])
        self.sink.write(prefix + "/OUTPUT.bin", after[2])
        self.sink.document(prefix + "/RETURN.json", record)
        self.active = None
        need(record["readonly_inputs_unchanged"], "native modified readonly input")
        if status != HEAD_BYTES:
            need(record["refusal_output_unchanged"], "native refusal partially wrote output")
            raise ValueError("native patch refused complete status " + hex(status))
        self.successful += 1
        self.deadline()
        return after[2]

    def preserve_active(self):
        if self.active is None:
            return None
        label, source, program, output = self.active
        record = {"label": label, "outcome": "UNRESOLVED_PARTIAL_MEMORY_ONLY",
                  "does_not_prove_function_return": True}
        for name, buffer in (("BASE", source), ("PATCH", program), ("OUTPUT", output)):
            record[name] = self.sink.write("private/partial/" + label + "/" + name + ".bin",
                                           buffer.raw)
        return record

def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--plan", required=True, type=Path)
    args.add_argument("--plan-sha256", required=True)
    args.add_argument("--source-seal", required=True, type=Path)
    args.add_argument("--source-seal-sha256", required=True)
    args = args.parse_args()
    os.umask(0o077)
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_AS, (AS_BYTES, AS_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024 * 1024,) * 2)
    started = time.monotonic()
    started_cpu = time.process_time()
    def alarm(signum, frame):
        raise TimeoutError("fixed finalization alarm")
    signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, FINALIZATION_ALARM_SECONDS)
    def deadline():
        if time.monotonic() - started > SCIENCE_WALL_SECONDS:
            raise TimeoutError("fixed six-second science acceptance deadline")

    need(OUT_FIXED.parent.is_dir() and not OUT_FIXED.parent.is_symlink(),
         "fixed output parent must already exist")
    free = os.statvfs(OUT_FIXED.parent)
    need(free.f_bavail * free.f_frsize >= MIN_FREE_BYTES, "16 MiB output admission")
    OUT_FIXED.mkdir(mode=0o700, exist_ok=False)
    sink = Sink(OUT_FIXED)
    native = None
    snapshots = {}
    stage = "attempt_created"
    load_started = False
    complete = False
    failure = None
    arm_reports = []
    counters = {"raw_checkpoint_read_intents": 0, "raw_checkpoint_reads_returned": 0,
                "snapshot_parse_dispatches": 0, "snapshot_parses_returned": 0,
                "plan_rebuild_dispatches": 0, "native_payload_rebuild_dispatches": 0, "patch_program_pairs": 0,
                "completed_roundtrips": 0}
    sink.document("ATTEMPT.json", {
        "schema": "wsp-fair-native-head-application-attempt-v1",
        "request_key": "wsp-fair-native-head-apply-20261215-5177-v1",
        "pid": os.getpid(), "plan_sha256": args.plan_sha256,
        "source_seal_sha256": args.source_seal_sha256, "native_intents": 0,
        "no_retry": True, "quality_acceptance": False})
    try:
        raw_plan = read_bound(args.plan, None, 65536)
        raw_seal = read_bound(args.source_seal, None, 65536)
        need(sha(raw_plan) == args.plan_sha256 and sha(raw_seal) == args.source_seal_sha256,
             "frozen plan/source seal")
        plan_doc, seal = parse(raw_plan), parse(raw_seal)
        need(plan_doc["schema"] == "wsp-fair-native-head-application-plan-v1",
             "plan schema")
        need(plan_doc["source_seal_sha256"] == args.source_seal_sha256,
             "plan/source seal binding")
        need(plan_doc["output"] == str(OUT_FIXED) and tuple(plan_doc["arm_order"]) == ARM_ORDER,
             "fixed output/order")
        need(plan_doc["maximum_native_calls"] == MAX_NATIVE
             and plan_doc["science_wall_seconds"] == SCIENCE_WALL_SECONDS
             and plan_doc["finalization_alarm_seconds"] == FINALIZATION_ALARM_SECONDS
             and plan_doc["cpu_seconds"] == CPU_SECONDS
             and plan_doc["address_space_bytes"] == AS_BYTES, "frozen budget")
        need(set(seal["files"]) == set(SOURCE_NAMES), "exact source whitelist")
        here = Path(__file__).resolve().parent
        for name in SOURCE_NAMES:
            read_bound(here / name, seal["files"][name], 131072)
        pins_raw = read_bound(here / "INPUT_PINS.json", plan_doc["input_pins"], 65536)
        pins = parse(pins_raw)
        need(pins["schema"] == "wsp-fair-native-head-input-pins-v1", "input pins schema")
        need(tuple(pins["candidate_order"]) == ARM_ORDER, "fixed candidate order")
        need(pins["layout"] == {
            "schema": "joint-policy-v1", "public_dimensions": 43,
            "head_dimensions": [85, 48, 4],
            "word_order": "for row in 0..3: w2[row][0..47], then b2[row]",
            "head_words": 196, "Q_indices_inclusive": [0, 146],
            "Belief_indices_inclusive": [147, 195]}, "exact physical layout")
        env = pins["environment"]
        need(platform.system() == env["system"] and platform.machine() == env["machine"]
             and platform.python_version() == env["python"]
             and sys.byteorder == "little" and struct.calcsize("P") == 8
             and struct.calcsize("l") == 8, "registered host ABI")
        need(os.confstr("CS_GNU_LIBC_VERSION") == env["glibc"], "registered libc profile")
        for name in ("python", "timeout", "AGENTS"):
            item = pins["support_files"][name]
            read_bound(item["path"], item["identity"], 16 * 1024 * 1024)
        need(str(Path(sys.executable).resolve()) == pins["support_files"]["python"]["path"],
             "fixed interpreter")
        image_item = pins["native"]["image"]
        receipt_item = pins["native"]["build_receipt"]
        image = read_bound(image_item["path"], image_item["identity"], 65536)
        build_raw = read_bound(receipt_item["path"], receipt_item["identity"], 65536)
        hia_item = pins["native"]["generated_hia_source"]
        read_bound(hia_item["path"], hia_item["identity"], 65536)
        build = parse(build_raw)
        need(sha(image) == IMAGE_SHA and build["entry"] == ENTRY
             and build["build"]["artifact_sha256"] == IMAGE_SHA
             and build["build"]["claims"]["direct_machine_code"] is True
             and build["build"]["claims"]["fallback_used"] is False,
             "qualified native image/build/entry")
        for name in ("api", "contract", "fit53_adapter"):
            need(name not in sys.modules, "vendor module collision")
        sys.path.insert(0, str(here / "vendor"))
        from fit53_adapter import Snapshot, plan, rebuild
        stage = "checkpoint_preflight"
        facts, edits = {}, {}
        for label in ("A",) + ARM_ORDER:
            item = pins["checkpoints"][label]
            counters["raw_checkpoint_read_intents"] += 1
            raw = read_bound(item["path"], item["artifact"], 4 * 1024 * 1024)
            counters["raw_checkpoint_reads_returned"] += 1
            counters["snapshot_parse_dispatches"] += 1
            snapshots[label] = Snapshot.read(raw, "gzip")
            counters["snapshot_parses_returned"] += 1
            snap = snapshots[label]
            need(identity(snap.canonical) == item["canonical"],
                 "registered canonical model: " + label)
            need(len(snap.payload) == HEAD_BYTES, "196-word payload")
            facts[label] = {"artifact": identity(snap.artifact),
                            "canonical": identity(snap.canonical),
                            "head": identity(snap.payload)}
            deadline()
        parent = snapshots["A"]
        for label in ARM_ORDER:
            target = snapshots[label]
            need(target.payload[Q_BYTES:] == parent.payload[Q_BYTES:],
                 "retained candidate changes Belief words")
            counters["plan_rebuild_dispatches"] += 1
            edit = plan(parent, target, tuple(range(147)))
            counters["patch_program_pairs"] += 1
            need(len(edit.forward) // 24 == pins["checkpoints"][label]["expected_changed_Q_words"],
                 "registered changed-word count")
            old = struct.unpack("<196Q", parent.payload)
            new = struct.unpack("<196Q", target.payload)
            records = list(struct.iter_unpack("<QQQ", edit.forward))
            need(all(0 <= i < 147 and x == old[i] and y == new[i]
                     for i, x, y in records), "physical Q record mapping")
            need(all(records[k-1][0] < records[k][0] for k in range(1, len(records))),
                 "strict record order")
            need(edit.inverse == b"".join(struct.pack("<QQQ", i, y, x)
                                         for i, x, y in records), "exact inverse program")
            edits[label] = edit
            sink.write("private/" + label + "/FORWARD_PATCH.bin", edit.forward)
            sink.write("private/" + label + "/INVERSE_PATCH.bin", edit.inverse)
            sink.write("private/" + label + "/PLAN.json", edit.document)
            facts[label]["changed_Q_words"] = len(records)
            facts[label]["all_nonhead_fields_from_A"] = True
            facts[label]["Belief_words_equal_A"] = True
            deadline()
        sink.document("PREFLIGHT.json", {"inputs": facts, "all_preflight_checks_passed": True,
                                        "native_calls": 0, "layout": pins["layout"]})
        sink.write("private/native/word_patch.so", image)
        sink.write("private/native/build.json", build_raw)
        stage = "native_load"
        sink.document("NATIVE_LOAD_INTENT.json", {"image": identity(image), "entry": ENTRY,
                                                 "native_call_upper_bound": 0})
        load_started = True
        native = NativePatch(OUT_FIXED / "private/native/word_patch.so", sink, deadline)
        for label in ARM_ORDER:
            edit, target = edits[label], snapshots[label]
            stage = label + "_forward"
            changed = native.apply(label + "_forward", parent.payload, edit.forward)
            need(changed == target.payload, "native payload fails the full 196-word target identity")
            need(changed[Q_BYTES:] == parent.payload[Q_BYTES:], "49 Belief words changed")
            forward_equal = sum(x == y for x, y in zip(struct.unpack("<196Q", changed),
                                      struct.unpack("<196Q", target.payload), strict=True))
            counters["native_payload_rebuild_dispatches"] += 1
            target_canonical = rebuild(parent.canonical, changed)
            need(target_canonical == target.canonical, "full target canonical differs")
            sink.write("private/" + label + "/NATIVE_CANONICAL.json", target_canonical)
            stage = label + "_inverse"
            restored = native.apply(label + "_inverse", changed, edit.inverse)
            need(restored == parent.payload, "all 196 parent words not restored")
            restored_equal = sum(x == y for x, y in zip(struct.unpack("<196Q", restored),
                                      struct.unpack("<196Q", parent.payload), strict=True))
            counters["native_payload_rebuild_dispatches"] += 1
            restored_canonical = rebuild(parent.canonical, restored)
            need(restored_canonical == parent.canonical, "parent canonical not restored")
            sink.write("private/" + label + "/RESTORED_CANONICAL.json", restored_canonical)
            counters["completed_roundtrips"] += 1
            arm_reports.append({
                "arm": label, "changed_Q_words": len(edit.forward) // 24,
                "Q_support_words": 147, "Belief_words_unchanged": 49,
                "native_forward_matching_words": forward_equal,
                "native_inverse_matching_words": restored_equal,
                "native_candidate_canonical": identity(target_canonical),
                "restored_A_canonical": identity(restored_canonical),
                "forward_head": identity(changed), "restored_head": identity(restored),
                "nonhead_content_from_A": True, "existing_target_replayed_only": True,
                "new_weight_candidate": False, "quality_evaluation": False,
                "selected_model_changed": False})
            deadline()
        stage = "original_input_readback"
        for label in ("A",) + ARM_ORDER:
            item = pins["checkpoints"][label]
            counters["raw_checkpoint_read_intents"] += 1
            reread = read_bound(item["path"], item["artifact"], 4 * 1024 * 1024)
            counters["raw_checkpoint_reads_returned"] += 1
            need(reread == snapshots[label].artifact, "original gzip changed")
        need(native.counts() == {"intent_upper_bound": 4, "ffi_attempts": 4,
                                "ffi_returns": 4, "successful_status": 4},
             "exact four successful calls")
        deadline()
        science_elapsed = time.monotonic() - started
        stage = "finalization"
        result = {
            "schema": "wsp-fair-native-head-application-result-v1",
            "status": "PASS_PHYSICAL_HEAD_REPLAY_AND_INVERSE",
            "plan_sha256": args.plan_sha256,
            "source_seal_sha256": args.source_seal_sha256,
            "input_pins_sha256": sha(pins_raw), "image_sha256": IMAGE_SHA,
            "entry": ENTRY, "arms": arm_reports, "native": native.counts(),
            "work": counters, "original_gzip_inputs_unchanged": True,
            "gzip_recompression_performed": False,
            "native_image_load_started": load_started,
            "new_model_forward": 0, "new_DP": 0, "new_solver": 0,
            "new_optimizer": 0, "new_training": 0, "new_candidates": 0,
            "new_builds": 0, "Runtime_Rust_tests": 0, "complete_Runtime_CI": "NOT_RUN",
            "controller_native_calls": 0, "Q32_path_or_DAG_native_calls": 0,
            "quality_acceptance": False, "production_or_selected_model_write": False,
            "science_elapsed_seconds": science_elapsed,
            "cpu_seconds_so_far": time.process_time() - started_cpu}
        result_id = sink.document("RESULTS.json", result)
        sink.document("OUTPUT_MANIFEST.json", {"files": sink.files,
                                               "manifest_and_complete_excluded": True})
        sink.document("COMPLETE.json", {"status": result["status"], "result": result_id,
                                         "native": native.counts(),
                                         "elapsed_seconds": time.monotonic() - started})
        complete = True
    except BaseException as exc:
        failure = {"type": type(exc).__name__, "message": str(exc)[:2048], "stage": stage}
        if native is not None:
            try:
                partial = native.preserve_active()
                if partial is not None:
                    failure["partial_native_memory"] = partial
            except BaseException as preserving:
                failure["partial_preservation_error"] = type(preserving).__name__
        report = {"schema": "wsp-fair-native-head-application-failure-v1",
                  "failure": failure, "native": None if native is None else native.counts(),
                  "work": counters, "completed_arms": arm_reports,
                  "native_image_load_started": load_started, "retry_permitted": False,
                  "original_or_selected_model_write": False,
                  "quality_acceptance": False,
                  "elapsed_seconds": time.monotonic() - started}
        try:
            sink.document("FAILURE.json", report)
        except BaseException as preserving:
            failure["failure_file_write_error"] = type(preserving).__name__
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        print(canonical({"completed": complete, "failure": failure,
                         "native": None if native is None else native.counts(),
                         "output": str(OUT_FIXED), "no_retry": True}).decode(), flush=True)
    return 0 if complete else 1

if __name__ == "__main__":
    raise SystemExit(main())
