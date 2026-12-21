"""Explicit trusted linked-selfhost call adapter for the configured HCSN worker.

This executes only the administrator/package-pinned original child and image.
It does not compile, obtain an owned slot, adopt a model, or accept executable
paths from an analyze request. All original child limits remain unchanged.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import stat
import subprocess
import sys
import time

from .errors import need, loads, WeightError
from .hcsn_paired_contract import exact, uint, json_bytes

ORIGINAL_CHILD_SHA256 = "e7558d8f5d2adbae94125666f551df223546ecd078c2eccd8c56448af4c4400d"
MAX_EXTENT = 1 << 20


def pin_bytes(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def metadata(value):
    return tuple(getattr(value, key) for key in
                 ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns",
                  "st_mode", "st_uid", "st_gid", "st_nlink"))


def read_pinned(policy, pin, limit):
    exact(pin, {"path", "bytes", "sha256"}, "file pin")
    uint(pin["bytes"], "file bytes", limit)
    path = policy.read(pin["path"])
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size == pin["bytes"],
             "HCSN_CUSTODY", "Pinned regular file extent differs")
        with os.fdopen(os.dup(fd), "rb") as stream:
            raw = stream.read(pin["bytes"] + 1)
            need(stream.read(1) == b"", "HCSN_CUSTODY", "Pinned file EOF differs")
        after = os.fstat(fd)
        need(metadata(before) == metadata(after) == metadata(path.stat())
             and policy.read(pin["path"]) == path,
             "HCSN_CUSTODY", "File metadata/path changed while reading")
        need(pin_bytes(raw) == {"bytes": pin["bytes"], "sha256": pin["sha256"]},
             "HCSN_CUSTODY", "Complete file bytes differ")
        return raw
    finally:
        os.close(fd)


def reserve_evidence(store, length):
    if store is not None:
        need(type(length) is int and 0 <= length <= store.max_artifact_bytes
             and store.total_bytes + length <= store.max_total_bytes,
             "ARTIFACT_LIMIT", "Original session artifact byte budget exceeded")
        # Conservative reservation remains charged even if a later write fails.
        store.total_bytes += length


def create_bytes(path, raw, store=None):
    reserve_evidence(store, len(raw))
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    directory_fd = os.open(Path(path).parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return {**pin_bytes(raw), "path": str(Path(path).resolve())}


def observation():
    own = resource.getrusage(resource.RUSAGE_SELF)
    child = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {
        "monotonic_ns": time.monotonic_ns(),
        "self_user_seconds": own.ru_utime, "self_system_seconds": own.ru_stime,
        "reaped_child_user_seconds": child.ru_utime,
        "reaped_child_system_seconds": child.ru_stime,
        "self_lifetime_peak_rss_bytes": own.ru_maxrss * 1024,
        "reaped_child_lifetime_peak_rss_bytes": child.ru_maxrss * 1024,
        "accounting_scope": "Linux process and fully reaped serial children; not provider-wide or hard aggregate",
    }


class NativeSequenceAdapter:
    def __init__(self, policy, configured, evidence_store=None):
        exact(configured, {"python", "child", "image", "qualification"}, "native configuration")
        need(sys.platform == "linux", "HCSN_NATIVE_PROFILE", "Original Linux native child required")
        self.policy, self.configured = policy, configured
        self.evidence_store = evidence_store
        need(configured["child"]["sha256"] == ORIGINAL_CHILD_SHA256,
             "HCSN_NATIVE_PROFILE", "Original child source identity required")
        need(Path(sys.executable).resolve() == policy.read(configured["python"]["path"]),
             "HCSN_NATIVE_PROFILE", "Configured interpreter differs from current worker")
        self.initial = {
            name: read_pinned(policy, configured[name], limit)
            for name, limit in (("python", 64 << 20), ("child", 128 << 10),
                                ("image", 4 << 20), ("qualification", 4 << 20))
        }
        report = loads(self.initial["qualification"])
        need(type(report) is dict
             and report.get("schema") == "hepta.hcsn.full166-single-call-native-integration-observation.v1"
             and report.get("status") == "FULL166_SINGLE_CALL_FIXED_INTEGRATION_OBSERVED"
             and report.get("failure") is None and report.get("custody_errors") == []
             and report.get("native_whole_sequence_on_declared_fixtures_observed") is True
             and report.get("execution_image_format") == "linked-selfhost"
             and report.get("explicit_module_profile") == "selfhost_elf"
             and report.get("compile_calls_if_complete") == 1
             and report.get("sequence_calls_if_complete") == 33
             and report.get("linker_calls_if_complete") == 1,
             "HCSN_NATIVE_PROFILE", "Complete original owned-profile integration report required")
        linked = report.get("owned_elf", {}).get("linked_image", {})
        need(linked.get("sha256") == configured["image"]["sha256"]
             and type(linked.get("bytes")) is int and linked["bytes"] == configured["image"]["bytes"]
             and linked.get("format") == "linked-selfhost",
             "HCSN_NATIVE_PROFILE", "Qualified image binding differs")
        # Root's normal configuration pins the full original report and image.
        # This is identity verification, not a new compilation or transferred
        # authority for Runtime owned slots or a proof of original golden parity.

    def custody(self):
        for name, before in self.initial.items():
            need(read_pinned(self.policy, self.configured[name], len(before)) == before,
                 "HCSN_CUSTODY", "Original native dependency changed", item=name)

    def invoke(self, directory, payload, output_bytes, scratch_bytes):
        need(type(payload) is bytes and 0 < len(payload) <= MAX_EXTENT,
             "HCSN_EXTENT", "Original input extent")
        uint(output_bytes, "output extent", MAX_EXTENT)
        uint(scratch_bytes, "scratch extent", MAX_EXTENT)
        directory = Path(directory)
        directory.mkdir(mode=0o700, parents=False, exist_ok=False)
        self.custody()
        input_path, output_path = directory / "input.bin", directory / "output.bin"
        create_bytes(input_path, payload, self.evidence_store)
        request = {
            "format": "linked-selfhost",
            "image": str(self.policy.read(self.configured["image"]["path"])),
            "image_sha256": self.configured["image"]["sha256"],
            "source": str(input_path.resolve()), "source_sha256": pin_bytes(payload)["sha256"],
            "capacity": output_bytes, "workspace_size": scratch_bytes,
            "workspace_fill": 0, "output": str(output_path.resolve()),
        }
        request_path = directory / "request.json"
        request_pin = create_bytes(request_path, json_bytes(request) + b"\n", self.evidence_store)
        before = observation()
        create_bytes(directory / "START.json",
                     json.dumps({"request": request_pin, "observed": before},
                                sort_keys=True, allow_nan=False).encode() + b"\n", self.evidence_store)
        # The pinned child writes exactly this range; reserve before the effect.
        reserve_evidence(self.evidence_store, output_bytes)
        returned = receipt = output = failure = None
        stdout, stderr = b"", b""
        try:
            try:
                returned = subprocess.run(
                    [str(self.policy.read(self.configured["python"]["path"])),
                     "-I", "-S", "-B", str(self.policy.read(self.configured["child"]["path"])),
                     str(request_path.resolve())],
                    cwd=directory, capture_output=True, timeout=20, check=False)
                stdout, stderr = returned.stdout, returned.stderr
            except subprocess.TimeoutExpired as error:
                stdout, stderr = error.stdout or b"", error.stderr or b""
                raise WeightError("HCSN_NATIVE_TIMEOUT", "Original native child reached 20 seconds")
            need(returned.returncode == 0 and not stderr, "HCSN_NATIVE_FAILURE",
                 "Original child did not return a clean successful terminal",
                 returncode=returned.returncode)
            receipt = loads(stdout)
            need(type(receipt) is dict and receipt.get("status") == "returned"
                 and type(receipt.get("abi_status")) is int and receipt["abi_status"] == 0
                 and type(receipt.get("core_u32")) is int and receipt["core_u32"] == 0
                 and type(receipt.get("result_u64")) is int and receipt["result_u64"] == 0
                 and receipt.get("source_unchanged") is True
                 and receipt.get("forbidden_compiler_modules_loaded") == []
                 and receipt.get("source_sha256") == request["source_sha256"]
                 and receipt.get("image_sha256") == request["image_sha256"],
                 "HCSN_NATIVE_RECEIPT", "Original complete successful native receipt required")
            limits = receipt.get("limits", {})
            need(limits.get("cpu_seconds") == 10 and limits.get("address_bytes") == 256 << 20
                 and limits.get("stack_bytes") == 8 << 20 and limits.get("core_dumpable") is False
                 and limits.get("output_capacity") == output_bytes
                 and limits.get("workspace_bytes") == scratch_bytes,
                 "HCSN_NATIVE_RECEIPT", "Original child limits differ")
            output_pin = {"path": str(output_path.resolve()), "bytes": output_bytes,
                          "sha256": receipt.get("output_sha256")}
            output = read_pinned(self.policy, output_pin, MAX_EXTENT)
            with output_path.open("rb") as stream:
                os.fsync(stream.fileno())
            need(input_path.read_bytes() == payload
                 and request_path.read_bytes() == json_bytes(request) + b"\n",
                 "HCSN_CUSTODY", "Native input or request changed")
        except BaseException as error:
            failure = {"type": type(error).__name__, "message": str(error)[:2048]}
            raise
        finally:
            after = observation()
            streams = {
                "stdout": create_bytes(directory / "stdout.log", stdout, self.evidence_store),
                "stderr": create_bytes(directory / "stderr.log", stderr, self.evidence_store),
            }
            custody_error = None
            try:
                self.custody()
            except BaseException as error:
                custody_error = {"type": type(error).__name__, "message": str(error)[:2048]}
            document = {"request": request_pin, "native": receipt, "failure": failure,
                        "custody_error": custody_error, "streams": streams,
                        "before": before, "after": after,
                        "returncode": None if returned is None else returned.returncode,
                        "output": None if output is None else pin_bytes(output)}
            create_bytes(directory / "OBSERVATION.json",
                         json.dumps(document, sort_keys=True, allow_nan=False).encode() + b"\n",
                         self.evidence_store)
            if custody_error is not None:
                raise WeightError("HCSN_CUSTODY", "Native dependency changed; original partial retained",
                                  custody_error)
        return output, document
