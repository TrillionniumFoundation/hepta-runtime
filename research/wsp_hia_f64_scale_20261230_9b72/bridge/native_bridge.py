"""Fixed, offline HIA generation of twelve Stage C decoder weight payloads.

Torch is used only to read frozen CURRENT tensor bytes. Every output weight
word is returned by the qualified integer HIA ELF. This program never creates
a Predictor, computes scientific quality, calls backward, or edits a checkpoint.
"""
import argparse
import ctypes
import gc
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import stat
import struct
import sys
import time


ARMS = ["original_mean", "original_ndu", "context_mean", "context_ndu"]
METHODS = ["direct_B", "projected_gradient_512", "zero_endpoint"]
LAYOUT = [
    {"name": "speech.decoder.2.weight", "shape": [4096, 64], "offset": 0, "bytes": 2097152},
    {"name": "speech.decoder.2.bias", "shape": [4096], "offset": 2097152, "bytes": 32768},
]
NAMES = [row["name"] for row in LAYOUT]
WORDS, PAYLOAD_BYTES, SCALE_CALLS = 266240, 2129920, 3194880
SIGN, ABS, ONE = 1 << 63, (1 << 63) - 1, 0x3FF0000000000000
ELF_SHA = "8290f9c003941a1c11684c3de078f6ce43948bed8e9f902d6abed5ac49db8e8b"
LOCAL_INPUTS = {
    "native_bridge.py", "STAGE_A_INPUTS.json", "QUALIFICATION_RESULT.json",
    "BUILD_RECEIPT.json", "QUALIFICATION_INDEPENDENT_REVIEW.json", "weight_f64_scale.so",
    "weight_f64_scale.hepta", "reference.py", "cases.py", "qualify.py",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encode(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False,
                       separators=(",", ":")) + "\n").encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def stamp(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode)


def read_exact(path, expected, cap=8 * 1024 ** 2):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path and 0 < expected["bytes"] <= cap,
            "bounded absolute regular input")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size == expected["bytes"], "input size/type")
        pieces, left = [], expected["bytes"] + 1
        while left:
            part = os.read(fd, min(left, 1024 ** 2))
            if not part:
                break
            pieces.append(part)
            left -= len(part)
        raw, after = b"".join(pieces), os.fstat(fd)
    finally:
        os.close(fd)
    require(stamp(before) == stamp(after) == stamp(path.stat()), "input changed during read")
    require(pin(raw) == {key: expected[key] for key in ("bytes", "sha256")}, "input hash/size")
    return raw


def filename(value):
    require(isinstance(value, str) and Path(value).name == value and value not in ("", ".", ".."),
            "single file name")
    return value


def tensor_bytes(torch, value):
    require(type(value) is torch.Tensor and value.dtype == torch.float64
            and str(value.device) == "cpu" and not value.requires_grad, "original CPU F64 tensor")
    return value.detach().contiguous().reshape(-1).view(torch.uint8).numpy().tobytes()


def tensor_id(torch, value):
    return {"shape": list(value.shape), "dtype": str(value.dtype), "device": str(value.device),
            "sha256": hashlib.sha256(tensor_bytes(torch, value)).hexdigest()}


def flatten(torch, current, row):
    require(type(current) is dict and set(current) == {"models", "accepted_steps", "generation"}
            and current["accepted_steps"] == 6 and current["generation"] == row["generation"],
            "original CURRENT generation/container")
    require(type(current["models"]) is dict and set(current["models"]) == {"image", "speech"},
            "two original models")
    refs = {}
    for kind, item in current["models"].items():
        require(type(item) is dict and set(item) == {"model", "head"}
                and type(item["model"]) is dict and len(item["model"]) == 22, "model state container")
        for name, value in item["model"].items():
            refs[kind + "." + name] = value
        if row["architecture"] == "context":
            require(type(item["head"]) is dict and set(item["head"]) == {"linear.weight", "linear.bias"},
                    "context head state")
            for name, value in item["head"].items():
                refs[kind + ".context_head." + name] = value
        else:
            require(row["architecture"] == "original" and item["head"] is None, "original head absent")
    require({name: tensor_id(torch, value) for name, value in refs.items()} == row["all_parameter_identities"],
            "every original CURRENT tensor identity")
    for item in LAYOUT:
        require(list(refs[item["name"]].shape) == item["shape"], "selected decoder shape")
    return refs


def cgroup_observation():
    entry = next((line for line in Path("/proc/self/cgroup").read_text().splitlines()
                  if line.startswith("0::")), None)
    require(entry is not None, "cgroup v2 membership")
    root = Path("/sys/fs/cgroup") / entry[3:].lstrip("/")
    require(str(os.getpid()) in (root / "cgroup.procs").read_text().split(), "actual self cgroup")
    found = {key: (root / key).read_text().strip()
             for key in ("memory.max", "memory.peak", "memory.events", "cpu.max")}
    require(found["memory.max"] == str(2 * 1024 ** 3), "fixed 2 GiB cgroup cap")
    quota, period = found["cpu.max"].split()
    require(quota != "max" and int(quota) == int(period), "fixed one CPU quota")
    require(list(os.sched_getaffinity(0)) == [0] and os.getpriority(os.PRIO_PROCESS, 0) == 15,
            "fixed CPU 0 and nice 15")
    return {**found, "affinity": [0], "nice": 15}


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Output:
    def __init__(self, root, started):
        self.root, self.started = Path(root), started
        require(self.root.parent.resolve() == self.root.parent and self.root.parent.is_dir()
                and not self.root.exists(), "create-only isolated output")
        require(shutil.disk_usage(self.root.parent).free >= 128 * 1024 ** 2, "output free space")
        self.root.mkdir(mode=0o700)
        (self.root / "private").mkdir(mode=0o700)
        self.log = (self.root / "PROGRESS.public.ndjson").open("xb")
        self.events, self.public_bytes, self.private_bytes = 0, 0, 0
        sync_directory(self.root)

    def guard(self):
        require(time.monotonic() - self.started < 180, "fixed 180-second bridge deadline")

    def event(self, phase, payload):
        self.guard()
        raw = encode({"index": self.events, "phase": phase, "payload": payload})
        require(self.events < 1800 and len(raw) <= 4096 and self.public_bytes + len(raw) <= 4 * 1024 ** 2,
                "bounded block event log")
        require(self.log.write(raw) == len(raw), "complete event write")
        self.log.flush()
        os.fsync(self.log.fileno())
        self.events += 1
        self.public_bytes += len(raw)

    def save(self, name, value):
        raw = encode(value)
        require(len(raw) <= 4 * 1024 ** 2 and self.public_bytes + len(raw) <= 4 * 1024 ** 2,
                "bounded public result")
        target = self.root / filename(name)
        with target.open("xb") as stream:
            require(stream.write(raw) == len(raw), "complete result write")
            stream.flush()
            os.fsync(stream.fileno())
        sync_directory(self.root)
        require(read_exact(target, pin(raw)) == raw, "result readback")
        self.public_bytes += len(raw)
        return {"file": name, **pin(raw)}


def native_library(path, expected):
    raw = read_exact(path, expected)
    require(len(raw) == 18000 and hashlib.sha256(raw).hexdigest() == ELF_SHA, "qualified ELF identity")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(os.read(fd, len(raw) + 1) == raw, "descriptor-bound qualified ELF bytes")
        library = ctypes.CDLL("/proc/self/fd/" + str(fd))
        require(stamp(before) == stamp(os.fstat(fd)), "ELF unchanged while loading")
    finally:
        os.close(fd)
    for name in ("weight_f64_scale_admit", "weight_f64_scale_rne"):
        fn = getattr(library, name)
        fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        fn.restype = ctypes.c_uint64
    return library


def scale_candidate(library, words, k_word, expected_raw, old_pin, output, counts, name):
    require(type(k_word) is int and 0 <= k_word < 1 << 64 and (k_word & ABS) <= ONE
            and (not k_word & SIGN or (k_word & ABS) == 0), "fixed scale in [0,1] or signed zero")
    require(len(words) == WORDS and len(expected_raw) == PAYLOAD_BYTES, "complete candidate length")
    counts["admission_dispatched"] += 1
    admitted = library.weight_f64_scale_admit(0, k_word)
    counts["admission_returned"] += 1
    require(admitted == 1, "native scalar admission")
    target = output.root / "private" / filename(name)
    require(output.private_bytes + PAYLOAD_BYTES <= 12 * PAYLOAD_BYTES, "fixed full-payload output cap")
    with target.open("xb") as stream:
        for start in range(0, WORDS, 4096):
            output.guard()
            stop = min(WORDS, start + 4096)
            output.event("native_block_dispatch", {"file": name, "start": start, "stop": stop,
                         "scale_calls_before": counts["scale_dispatched"]})
            block = bytearray((stop - start) * 8)
            for offset, word in enumerate(words[start:stop]):
                require(counts["scale_dispatched"] < SCALE_CALLS, "fixed native ABI budget")
                counts["scale_dispatched"] += 1
                result = library.weight_f64_scale_rne(word, k_word)
                counts["scale_returned"] += 1
                require((result >> 52) & 2047 != 2047, "finite native result")
                struct.pack_into("<Q", block, offset * 8, result)
            raw = bytes(block)
            require(raw == expected_raw[start * 8:stop * 8], "native result differs from frozen Stage C bytes")
            require(stream.write(raw) == len(raw), "complete private block write")
            output.private_bytes += len(raw)
            output.event("native_block_return", {"file": name, "start": start, "stop": stop,
                         "scale_calls_after": counts["scale_returned"], "block_sha256": hashlib.sha256(raw).hexdigest()})
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(output.root / "private")
    require(read_exact(target, old_pin) == expected_raw, "whole HIA file byte-for-byte equality")
    return {"file": name, **pin(expected_raw)}


def run_matrix(torch, library, protocol, stage_a, stage_c, output, result):
    require([row["arm"] for row in stage_a["arms"]] == ARMS
            and [row["arm"] for row in stage_c["arms"]] == ARMS, "fixed four-arm order")
    counts = result["counts"]
    for row, c_arm in zip(stage_a["arms"], stage_c["arms"]):
        output.guard()
        checkpoint = Path(stage_a["original_root"]) / row["checkpoint"]["relative_path"]
        current_raw = read_exact(checkpoint, row["checkpoint"])
        counts["checkpoint_loads"] += 1
        current = torch.load(io.BytesIO(current_raw), weights_only=True, map_location="cpu")
        refs = flatten(torch, current, row)
        expected_ids = row["all_parameter_identities"]
        require(c_arm["original_generation"] == row["generation"]
                and {key: c_arm["checkpoint"][key] for key in ("bytes", "sha256")} == pin(current_raw)
                and c_arm["all_original_CURRENT_tensors_unchanged"] is True
                and c_arm["all_methods_complete"] is True, "successful Stage C current binding")
        speech_ids = {name: value for name, value in expected_ids.items() if name.startswith("speech.")}
        require(c_arm["original_parameter_ids"] == speech_ids, "Stage C original speech parameter identities")
        original_payload = b"".join(tensor_bytes(torch, refs[name]) for name in NAMES)
        require(len(original_payload) == PAYLOAD_BYTES, "original selected parameter bytes")
        words = tuple(word[0] for word in struct.iter_unpack("<Q", original_payload))
        require(len(words) == WORDS and all((word >> 52) & 2047 != 2047 for word in words),
                "all original weight words finite")
        arm = {"arm": row["arm"], "original_generation": row["generation"],
               "checkpoint": row["checkpoint"], "parent_selected_payload": pin(original_payload), "methods": []}
        result["arms"].append(arm)
        require([method["method"] for method in c_arm["methods"]] == ["unchanged"] + METHODS,
                "fixed Stage C method order")
        for c_method in c_arm["methods"][1:]:
            output.guard()
            started, cpu_started = time.monotonic(), time.process_time()
            method = c_method["method"]
            require(c_method["all_parameter_bytes_restored"] is True
                    and c_method["full_restore_replay_bits_identical"] is True
                    and c_method["weight_layout"] == LAYOUT, "Stage C restored and layout validated")
            k = float.fromhex(c_method["k_hex"])
            require(k.hex() == c_method["k_hex"] and k == c_method["k"], "canonical exact candidate scalar")
            numerator, denominator = k.as_integer_ratio()
            require(c_method["k_ratio"] == {"numerator": str(numerator), "denominator": str(denominator)},
                    "candidate rational equality")
            k_word = struct.unpack("<Q", struct.pack("<d", k))[0]
            name = row["arm"] + "." + method + ".f64le"
            old_pin = c_method["private_weights"]
            require(old_pin["file"] == name and old_pin["bytes"] == PAYLOAD_BYTES, "fixed candidate identity")
            old_path = Path(protocol["stage_C_private_directory"]) / filename(name)
            expected_raw = read_exact(old_path, old_pin)
            require(set(c_method["parameter_ids"]) == set(speech_ids), "complete Stage C speech identity set")
            for param, identity in c_method["parameter_ids"].items():
                if param not in NAMES:
                    require(identity == speech_ids[param], "unselected Stage C parameter unchanged")
            for item in LAYOUT:
                data = expected_raw[item["offset"]:item["offset"] + item["bytes"]]
                require(c_method["parameter_ids"][item["name"]] == {
                    "shape": item["shape"], "dtype": "torch.float64", "device": "cpu",
                    "sha256": hashlib.sha256(data).hexdigest()}, "Stage C selected parameter file bytes")
            native_pin = scale_candidate(library, words, k_word, expected_raw, old_pin, output, counts, name)
            require(read_exact(old_path, old_pin) == expected_raw, "Stage C payload unchanged after native use")
            counts["candidates"] += 1
            arm["methods"].append({
                "method": method, "k_hex": c_method["k_hex"], "k_word_hex": f"{k_word:016x}",
                "k_ratio": c_method["k_ratio"], "generation": c_method["generation"],
                "private_weights": native_pin, "source_C_private_weights": old_pin,
                "all_bytes_equal_C": True, "tensor_layout": LAYOUT,
                "native_scale_calls": WORDS, "wall_seconds": time.monotonic() - started,
                "CPU_seconds": time.process_time() - cpu_started,
            })
        require({name: tensor_id(torch, value) for name, value in refs.items()} == expected_ids,
                "all in-memory original CURRENT tensors unchanged")
        require(read_exact(checkpoint, row["checkpoint"]) == current_raw, "original CURRENT file unchanged")
        arm["all_original_CURRENT_tensors_unchanged"] = True
        arm["all_methods_complete"] = True
        del refs, current, current_raw, words, original_payload
        gc.collect()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--protocol", required=True)
    parser.add_argument("--protocol-sha256", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    here, protocol_path = Path(__file__).resolve().parent, Path(args.protocol)
    require(protocol_path.parent == here and protocol_path.name == "PROTOCOL.declared.public.json",
            "fixed protocol location")
    raw_protocol = protocol_path.read_bytes()
    require(len(raw_protocol) <= 64 * 1024
            and hashlib.sha256(raw_protocol).hexdigest() == args.protocol_sha256, "frozen protocol hash")
    protocol = json.loads(raw_protocol)
    require(protocol["schema"] == "hepta.speech-native-scale-bridge.protocol.v1"
            and str(here) == protocol["expected_task_directory"]
            and args.output == protocol["expected_output_directory"] == str(here / "output"), "protocol task/output")
    require(platform.system() == "Linux" and platform.machine() == "x86_64" and sys.byteorder == "little",
            "qualified Linux x86-64 little-endian runtime")
    require(set(protocol["local_inputs"]) == LOCAL_INPUTS, "complete frozen local source/artifact set")
    immutable = {name: read_exact(here / name, expected) for name, expected in protocol["local_inputs"].items()}
    stage_a = json.loads(immutable["STAGE_A_INPUTS.json"])
    qualification = json.loads(immutable["QUALIFICATION_RESULT.json"])
    build = json.loads(immutable["BUILD_RECEIPT.json"])
    review = json.loads(immutable["QUALIFICATION_INDEPENDENT_REVIEW.json"])
    require(qualification["status"] == "passed" and qualification["abi_calls"] == 9408
            and qualification["transport_rejections"] == 14
            and qualification["build"]["artifact_sha256"] == build["artifact_sha256"] == ELF_SHA
            and build["artifact_bytes"] == 18000 and build["ok"] is True, "passed qualified ELF binding")
    for name, expected in qualification["source"].items():
        require(pin(immutable[name]) == expected, "qualified original source identity")
    require(review["status"] == "PASSED" and review["new_abi_calls"] == 0
            and review["qualification_result_sha256"] == pin(immutable["QUALIFICATION_RESULT.json"])["sha256"],
            "independent saved-log review binding")
    c_result_raw = read_exact(protocol["stage_C_result"]["path"], protocol["stage_C_result"])
    c_protocol_raw = read_exact(protocol["stage_C_protocol"]["path"], protocol["stage_C_protocol"])
    stage_c, c_protocol = json.loads(c_result_raw), json.loads(c_protocol_raw)
    require(stage_c["status"] == "COMPLETED_FOUR_CHECKPOINT_PARAMETER_COMPARISONS"
            and stage_c["execution_completed"] is True and stage_c["all_before_after_identities_pass"] is True
            and stage_c["protocol_sha256"] == pin(c_protocol_raw)["sha256"], "completed frozen Stage C")
    require({key: c_protocol["stage_A_inputs_copy"][key] for key in ("bytes", "sha256")}
            == pin(immutable["STAGE_A_INPUTS.json"]), "same Stage A frozen CURRENT declaration")
    require(stage_c["source_hashes"] == {expected["file"]: expected["sha256"] for expected in c_protocol["sources"]},
            "Stage C complete frozen source identities")
    require(Path(protocol["stage_C_private_directory"]) == Path(c_protocol["expected_output_directory"]) / "private",
            "original Stage C private output location")
    started, cpu_started = time.monotonic(), time.process_time()
    output = Output(args.output, started)
    counts = {name: 0 for name in ("checkpoint_loads", "admission_dispatched", "admission_returned",
                                   "scale_dispatched", "scale_returned", "candidates")}
    result = {
        "schema": "hepta.speech-native-scale-bridge.result.v1", "status": "FAILED_OR_PARTIAL",
        "execution_completed": False, "matrix_completed": False, "all_before_after_identities_pass": False,
        "protocol_sha256": args.protocol_sha256, "native_ELF": pin(immutable["weight_f64_scale.so"]),
        "qualification_result": pin(immutable["QUALIFICATION_RESULT.json"]),
        "qualification_independent_review": pin(immutable["QUALIFICATION_INDEPENDENT_REVIEW.json"]),
        "stage_C_result": pin(c_result_raw), "stage_C_protocol": pin(c_protocol_raw),
        "stage_A_inputs": pin(immutable["STAGE_A_INPUTS.json"]), "counts": counts, "arms": [],
        "model_forward_calls": 0, "gradient_calls": 0, "original_checkpoint_files_written": 0,
        "scientific_quality_evaluations": 0, "production_eligible": False, "all_input_machine_proof": False,
        "log_scope": "two durable block events per 4096 word calls; no claim of individual-call receipts",
    }
    def deadline(_signum, _frame):
        raise TimeoutError("fixed bridge deadline")
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(180)
    try:
        result["cgroup_before"] = cgroup_observation()
        runtime = stage_a["interpreter"]
        require(platform.python_version() == runtime["expected_python"]
                and str(Path(sys.executable).resolve()) == runtime["resolved_path"], "original interpreter version/path")
        read_exact(runtime["resolved_path"], runtime)
        import torch
        require(torch.__version__ == runtime["expected_torch"] == "2.9.1+cpu", "original CPU Torch runtime")
        torch.set_num_threads(1)
        torch.set_num_interop_threads(1)
        torch.set_grad_enabled(False)
        result["runtime"] = {"python": platform.python_version(), "torch": torch.__version__,
                             "torch_num_threads": torch.get_num_threads(),
                             "torch_interop_threads": torch.get_num_interop_threads(), "CUDA_used": False}
        library = native_library(here / "weight_f64_scale.so", protocol["local_inputs"]["weight_f64_scale.so"])
        run_matrix(torch, library, protocol, stage_a, stage_c, output, result)
        require(counts == {"checkpoint_loads": 4, "admission_dispatched": 12, "admission_returned": 12,
                           "scale_dispatched": SCALE_CALLS, "scale_returned": SCALE_CALLS, "candidates": 12},
                "complete frozen bridge counts")
        result["matrix_completed"] = True
    except Exception as error:
        result["error"] = {"type": type(error).__name__, "message": str(error)[:1000]}
    finally:
        signal.alarm(0)
        try:
            require(read_exact(protocol_path, pin(raw_protocol)) == raw_protocol, "protocol unchanged")
            for name, raw in immutable.items():
                require(read_exact(here / name, protocol["local_inputs"][name]) == raw, "local frozen input unchanged")
            require(read_exact(protocol["stage_C_result"]["path"], protocol["stage_C_result"]) == c_result_raw
                    and read_exact(protocol["stage_C_protocol"]["path"], protocol["stage_C_protocol"]) == c_protocol_raw,
                    "original Stage C records unchanged")
            for row in stage_a["arms"]:
                read_exact(Path(stage_a["original_root"]) / row["checkpoint"]["relative_path"], row["checkpoint"])
            result["cgroup_terminal"] = cgroup_observation()
            result["all_before_after_identities_pass"] = True
        except Exception as error:
            result["postcheck_error"] = {"type": type(error).__name__, "message": str(error)[:1000]}
    result["execution_completed"] = result["matrix_completed"] and result["all_before_after_identities_pass"]
    if result["execution_completed"]:
        result["status"] = "COMPLETED_ALL_NATIVE_ARTIFACTS"
    result.update({"wall_seconds": time.monotonic() - started, "CPU_seconds": time.process_time() - cpu_started,
                   "private_output_bytes": output.private_bytes, "public_block_events": output.events})
    output.log.close()
    result["progress_log"] = pin((output.root / "PROGRESS.public.ndjson").read_bytes())
    receipt = output.save("RESULT.public.json", result)
    print(json.dumps({"status": result["status"], "counts": counts, "result": receipt}, sort_keys=True), flush=True)
    return 0 if result["execution_completed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
