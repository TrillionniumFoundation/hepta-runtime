#!/usr/bin/env python3
"""Four bounded calls to the existing qualified Rust/HIA cohort owner.

This driver transports a pre-existing ACT candidate. It does not implement an
artifact store, journal, publisher, tensor kernel, model evaluator or trainer.
All state is isolated; source bytes are never replaced. Requests contain private
parameter words and belong in the private transaction directory, not Git.
"""
from __future__ import annotations

import argparse
from fractions import Fraction
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import time


SOURCE_SHA = "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
CANDIDATE_SHA = "5f1da94d498f58b5ee0159560841e8073a5185d6e4bb1a803e598a2d49042e9d"
CAPTURE_SHA = "36a9e6392fcd43c58085844f5991295555178e153f9bfb454023597dc41cdae2"
OBJECTIVE_SHA = "d2ad754a6b95552c51690a3ee5a1836099c48908ee63bbdcae9c01dd3ec8daa2"
CODE_BINDING_SHA = "82dbe108d5957c253f5d198e55859bb361ef6ba235c5fdb31708ac57ce199b52"
EXPECTED_SHAPES = {
    "model.act_head.2.A": [1, 64], "model.act_head.2.B": [2, 1],
    "model.scorer.1.A": [2, 768], "model.scorer.1.B": [4, 2],
    "model.scorer.3.A": [1, 768], "model.scorer.3.B": [1, 1],
}
ACT_NAMES = ("model.act_head.2.A", "model.act_head.2.B")
IDENTITY_FIELDS = {"code_sha256", "tensor_map_sha256", "data_manifest_sha256",
                   "objective_sha256", "dependency_manifest_sha256"}
MAX_CALLS, CALL_TIMEOUT, TOTAL_SECONDS = 4, 20, 120


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode()


def unique(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def decoded(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def digest(text):
    need(isinstance(text, str) and re.fullmatch("[0-9a-f]{64}", text), "SHA256 syntax")
    return text


def regular(path, limit):
    path = Path(path)
    need(path.is_absolute(), "absolute path required")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "regular single-link file required")
    need(before.st_size <= limit, "file size cap")
    raw = path.read_bytes()
    after = path.lstat()
    need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
         (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), "file changed while reading")
    need(len(raw) == before.st_size, "short file")
    return raw


def pinned(spec, limit=128 * 1024 * 1024):
    need(isinstance(spec, dict) and set(spec) == {"path", "sha256"}, "file pin schema")
    raw = regular(spec["path"], limit)
    need(sha(raw) == digest(spec["sha256"]), "file pin mismatch: " + spec["path"])
    return raw


def write_new(path, value):
    raw = value if isinstance(value, bytes) else encoded(value)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {"sha256": sha(raw), "bytes": len(raw)}


def parse_adapter(raw):
    need(len(raw) == 9988, "actual adapter must contain 9988 bytes")
    length = struct.unpack("<Q", raw[:8])[0]
    need(0 < length <= 16384 and 8 + length <= len(raw), "header length")
    header_bytes = raw[8:8 + length]
    header = decoded(header_bytes)
    need(set(header) == set(EXPECTED_SHAPES), "six-tensor domain")
    regions = []
    for name, entry in header.items():
        need(set(entry) == {"dtype", "shape", "data_offsets"}, "tensor descriptor schema")
        need(entry["dtype"] == "F32" and entry["shape"] == EXPECTED_SHAPES[name], "tensor shape/dtype")
        start, end = entry["data_offsets"]
        need(type(start) is int and type(end) is int and 0 <= start < end, "tensor offsets")
        need(end - start == 4 * math.prod(entry["shape"]), "tensor length")
        regions.append((start, end))
    regions.sort()
    need(regions[0][0] == 0 and all(a[1] == b[0] for a, b in zip(regions, regions[1:])), "overlap/gap")
    need(8 + length + regions[-1][1] == len(raw), "trailing bytes")
    for offset in range(8 + length, len(raw), 4):
        word = struct.unpack_from("<I", raw, offset)[0]
        need(((word >> 23) & 255) != 255, "nonfinite stored F32")
    return header, 8 + length, header_bytes


def exact_value(raw):
    return Fraction.from_float(struct.unpack("<f", raw)[0])


def radius(square):
    value = math.sqrt(float(square))
    while Fraction.from_float(value) ** 2 < square:
        value = math.nextafter(value, math.inf)
    need(math.isfinite(value) and value >= 0, "finite radius")
    return value


def budget(square, count):
    units = square * (1 << 298)
    need(units.denominator == 1, "F32 exact units")
    r = radius(square)
    return {"delta_squared_numerator": str(square.numerator),
            "delta_squared_denominator": str(square.denominator),
            "maximum_update_l2_norm": r,
            "radius_f64_bits": struct.pack(">d", r).hex(),
            "squared_update_units_hex": format(units.numerator, "x"),
            "squared_update_unit_exponent": -298,
            "elements_checked": count, "within_budget": True}


def changes(source, candidate):
    need(sha(source) == SOURCE_SHA and sha(candidate) == CANDIDATE_SHA, "actual source/candidate identity")
    old, origin, header_raw = parse_adapter(source)
    new, origin_new, new_header_raw = parse_adapter(candidate)
    need(old == new and origin == origin_new and source[:origin] == candidate[:origin_new], "unchanged header/layout")
    need(header_raw == new_header_raw, "header bytes")
    reconstructed = bytearray(source)
    members, budgets = [], []
    global_square, total = Fraction(), 0
    for name in sorted(old):
        start, end = old[name]["data_offsets"]
        left, right = source[origin + start:origin + end], candidate[origin + start:origin + end]
        if name not in ACT_NAMES:
            need(left == right, "unlisted scorer bytes changed")
            continue
        edits, square = [], Fraction()
        for index in range(len(left) // 4):
            a, b = left[4 * index:4 * index + 4], right[4 * index:4 * index + 4]
            if a != b:
                edits.append({"index": index, "expected_hex": a.hex(), "replacement_hex": b.hex()})
                square += (exact_value(b) - exact_value(a)) ** 2
                at = origin + start + 4 * index
                reconstructed[at:at + 4] = b
        expected_count = 64 if name == ACT_NAMES[0] else 2
        need(len(edits) == expected_count, "actual changed-word count")
        local = budget(square, len(edits))
        members.append({"tensor_name": name, "edits": edits,
                        "maximum_update_l2_norm": local["maximum_update_l2_norm"]})
        budgets.append({"tensor_name": name, **local})
        global_square += square
        total += len(edits)
    need(total == 66 and len(members) == 2 and bytes(reconstructed) == candidate, "complete candidate reconstruction")
    return members, {"member_budgets": budgets, "global_budget": budget(global_square, total),
                     "tensor_map_sha256": sha(header_raw), "factor_word_budget_is_effective_BA_budget": False,
                     "effective_and_global_model_budgets_verified_elsewhere": True}


def dependency_document(protocol):
    return {"schema": "hepta.laya-act.native-dependencies.v1",
            "owner": protocol["owner"], "profile": protocol["profile"], "kernel": protocol["kernel"],
            "owner_qualification": protocol["owner_qualification"],
            "original_torch_freeze_sha256": "8d9af71c4cd5316121ec024d74f35006132ab36be23296632c6662c6c2abc5c6",
            "original_source_binding_sha256": CODE_BINDING_SHA,
            "scope": "Actual finite F32 transport, inference_only, isolated state; no model quality admission"}


def identity(protocol, factor_report):
    return {"code_sha256": CODE_BINDING_SHA,
            "tensor_map_sha256": factor_report["tensor_map_sha256"],
            "data_manifest_sha256": CAPTURE_SHA, "objective_sha256": OBJECTIVE_SHA,
            "dependency_manifest_sha256": sha(encoded(dependency_document(protocol)))}


def check_native_budget(found, expected):
    for name in ("radius_f64_bits", "squared_update_units_hex", "squared_update_unit_exponent", "elements_checked", "within_budget"):
        need(found.get(name) == expected[name], "native exact budget mismatch: " + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", type=Path, required=True)
    parser.add_argument("--protocol-sha256", required=True)
    parser.add_argument("--execute", action="store_true", help="Run the original owner exactly four times after qualification/pin checks")
    args = parser.parse_args()
    os.umask(0o077)
    started = time.monotonic()
    protocol_raw = regular(args.protocol, 65536)
    need(sha(protocol_raw) == digest(args.protocol_sha256), "protocol hash")
    protocol = decoded(protocol_raw)
    need(protocol["schema"] == "hepta.laya-act.native-four-call-protocol.v1", "protocol schema")
    need(sha(regular(Path(__file__).absolute(), 262144)) == digest(protocol["driver_sha256"]), "driver self pin")
    need(protocol["maximum_owner_calls"] == MAX_CALLS and protocol["per_call_timeout_seconds"] == CALL_TIMEOUT,
         "fixed call/time budget")
    source, candidate = pinned(protocol["source"], 16384), pinned(protocol["candidate"], 16384)
    members, factors = changes(source, candidate)
    code_binding = pinned(protocol["original_source_binding"], 65536)
    need(sha(code_binding) == CODE_BINDING_SHA, "original deployed-source binding")
    owner_bytes = pinned(protocol["owner"])
    profile_bytes = pinned(protocol["profile"], 65536)
    pinned(protocol["kernel"], 16 * 1024 * 1024)
    need(decoded(profile_bytes)["kernel_sha256"] == protocol["kernel"]["sha256"], "profile kernel pin")
    qualification = decoded(pinned(protocol["owner_qualification"], 65536))
    need(qualification.get("ok") is True and qualification.get("owner_sha256") == sha(owner_bytes)
         and qualification.get("owner_calls") == 12 and qualification.get("native_output_consumed") is True
         and qualification.get("exact_native_reverse_verified") is True
         and qualification.get("same_request_retries_preserve_artifact_identity") is True,
         "new binary needs actual twelve-call original-owner qualification")
    ident = identity(protocol, factors)
    need(protocol["identity"] == ident and set(ident) == IDENTITY_FIELDS, "five actual identity fields")
    out = Path(protocol["output_directory"])
    need(out.is_absolute() and out.parent.resolve(strict=True) == Path(protocol["allowed_output_parent"]).resolve(strict=True), "isolated output parent")
    out.mkdir(mode=0o700, exist_ok=False)
    transcript = []
    fixed_pins = {name: protocol[name] for name in ("owner", "profile", "kernel", "owner_qualification", "original_source_binding", "source", "candidate")}
    frozen = {"schema": "hepta.laya-act.native-four-call-freeze.v1", "protocol_sha256": sha(protocol_raw),
              "driver_sha256": protocol["driver_sha256"], "execute_requested": args.execute,
              "pins": fixed_pins, "identity": ident, "factor_budgets": factors,
              "maximum_owner_calls": 4, "per_call_timeout_seconds": 20,
              "total_soft_seconds": TOTAL_SECONDS, "quality_admission": False,
              "model_calls": 0, "optimizer_calls": 0, "new_publisher_or_journal": False,
              "case_order": ["patch", "patch_exact_replay", "restore", "restore_exact_replay"]}
    write_new(out / "FROZEN.json", frozen)
    write_new(out / "DEPENDENCIES.json", dependency_document(protocol))
    config = {"state_dir": str(out / "owner-state"),
              "controller_workspace_roots": [str(Path(protocol["source"]["path"]).parent)],
              "hosts": {"fixture": {"ssh_target": "unused-never-contacted",
                                    "remote_state_dir": str(out / "unused-host-state"),
                                    "allow_execute": False, "allow_write": False}}}
    config_path = out / "runtime-config.json"
    config_pin = write_new(config_path, config)
    params = {"path": protocol["source"]["path"], "expected_sha256": SOURCE_SHA,
              "identity": ident, "members": members,
              "maximum_update_l2_norm": factors["global_budget"]["maximum_update_l2_norm"],
              "training": {"policy": "inference_only"}}
    params["request_id"] = sha(encoded({"domain": "hepta.laya-act.actual-owner-patch.v1",
                                       "protocol_sha256": sha(protocol_raw), "params": params}))
    patch = {"op": "patch", "params": params}
    write_new(out / "PATCH_REQUEST.json", patch)
    if not args.execute:
        write_new(out / "RESULT.json", {"schema": "hepta.laya-act.native-four-call-result.v1", "status": "PLANNED_NOT_EXECUTED",
                                       "owner_calls": 0, "quality_admission": False})
        print(json.dumps({"status": "PLANNED_NOT_EXECUTED", "owner_calls": 0}))
        return

    def immutable():
        for pin in fixed_pins.values():
            pinned(pin)
        need(sha(regular(config_path, 65536)) == config_pin["sha256"], "config changed")
        need(regular(Path(protocol["source"]["path"]), 16384) == source, "source changed")

    def call(label, request):
        need(len(transcript) < MAX_CALLS and time.monotonic() - started < TOTAL_SECONDS - CALL_TIMEOUT, "call budget")
        immutable()
        raw = encoded(request)
        write_new(out / "calls" / (label + ".request.json"), raw)
        argv = [protocol["owner"]["path"], str(config_path), protocol["profile"]["path"],
                protocol["profile"]["sha256"], protocol["kernel"]["path"]]
        item = {"label": label, "argv": argv, "request_sha256": sha(raw), "attempted": True}
        transcript.append(item)
        t = time.monotonic()
        try:
            run = subprocess.run(argv, input=raw, capture_output=True, timeout=CALL_TIMEOUT)
        except subprocess.TimeoutExpired as exc:
            write_new(out / "calls" / (label + ".stdout"), exc.stdout or b"")
            write_new(out / "calls" / (label + ".stderr"), exc.stderr or b"")
            item.update(timeout=True, wall_seconds=time.monotonic() - t)
            write_new(out / "calls" / (label + ".receipt.json"), item)
            raise
        write_new(out / "calls" / (label + ".stdout"), run.stdout)
        write_new(out / "calls" / (label + ".stderr"), run.stderr)
        item.update(exit_code=run.returncode, stdout_sha256=sha(run.stdout), stderr_sha256=sha(run.stderr),
                    wall_seconds=time.monotonic() - t)
        write_new(out / "calls" / (label + ".receipt.json"), item)
        immutable()
        need(run.returncode == 0, "owner exit failure")
        response = decoded(run.stdout)
        need(isinstance(response, dict) and response.get("ok") is True and isinstance(response.get("result"), dict), "owner response")
        return response["result"]

    def artifact(result, expected, forward):
        path = Path(result["artifact_path"])
        need(path.resolve(strict=True).is_relative_to((out / "owner-state" / "weight-artifacts-v1").resolve(strict=True)), "owner artifact containment")
        actual = regular(path, 16384)
        need(actual == expected and sha(actual) == result["sha256"], "complete native artifact differs")
        need(result.get("source_modified") is False, "source_modified flag")
        native = result["hia_patch"]
        need(native["ffi_return_word"] == 0 and native["batch_records"] == 66, "native 66-word output not consumed")
        need(native["identity"]["profile_sha256"] == protocol["profile"]["sha256"], "native profile identity")
        check_native_budget(result["global_budget"], factors["global_budget"])
        manifest_path = Path(result["manifest_path"])
        need(manifest_path.resolve(strict=True).is_relative_to(path.parent.resolve(strict=True)), "manifest containment")
        manifest = decoded(regular(manifest_path, 262144))
        need(len(manifest["member_budgets"]) == 2, "two native member budgets")
        for got, expected_budget in zip(manifest["member_budgets"], factors["member_budgets"]):
            check_native_budget(got, expected_budget)
        need(manifest["request"]["identity"] == ident, "native identity preserved")
        return {"artifact_id": result["artifact_id"], "sha256": sha(actual), "bytes": len(actual),
                "native_identity": native["identity"], "reused": result["reused"], "forward": forward}

    try:
        good = call("01_patch", patch)
        good_summary = artifact(good, candidate, True)
        need(good["reused"] is False, "new isolated patch unexpectedly reused")
        retry = call("02_patch_exact_replay", patch)
        artifact(retry, candidate, True)
        need(retry["artifact_id"] == good["artifact_id"] and retry["reused"] is True, "patch replay identity")
        restore = {"op": "restore", "params": {
            "request_id": sha(encoded({"domain": "hepta.laya-act.actual-owner-restore.v1",
                                        "protocol_sha256": sha(protocol_raw), "artifact_id": good["artifact_id"]})),
            "artifact_id": good["artifact_id"]}}
        write_new(out / "RESTORE_REQUEST.json", restore)
        back = call("03_restore", restore)
        restored_summary = artifact(back, source, False)
        need(back["hia_patch"]["identity"] == good["hia_patch"]["identity"], "restore original native identity")
        need(back["reused"] is False, "new isolated restore unexpectedly reused")
        again = call("04_restore_exact_replay", restore)
        artifact(again, source, False)
        need(again["artifact_id"] == back["artifact_id"] and again["reused"] is True, "restore replay identity")
        immutable()
        result = {"schema": "hepta.laya-act.native-four-call-result.v1", "status": "PASSED",
                  "owner_calls": len(transcript), "actual_changed_words": 66, "changed_tensors": 2,
                  "source_sha256": SOURCE_SHA, "candidate_sha256": CANDIDATE_SHA,
                  "owner_sha256": protocol["owner"]["sha256"], "protocol_sha256": sha(protocol_raw),
                  "patch": good_summary, "restore": restored_summary,
                  "patch_exact_replay": True, "restore_exact_replay": True,
                  "complete_candidate_bytes_verified": True, "complete_source_restored": True,
                  "original_source_unchanged": True, "native_exact_factor_budgets_verified": True,
                  "quality_admission": False, "model_calls": 0, "optimizer_calls": 0,
                  "production_changed": False, "wall_seconds": time.monotonic() - started}
        write_new(out / "RESULT.json", result)
        print(json.dumps(result, sort_keys=True))
    except BaseException as exc:
        failure = {"schema": "hepta.laya-act.native-four-call-result.v1", "status": "FAILED_PRESERVED_NO_RETRY",
                   "owner_calls_attempted": len(transcript), "exception_type": type(exc).__name__, "error": str(exc),
                   "wall_seconds": time.monotonic() - started, "quality_admission": False,
                   "all_previous_requests_preserved": True, "automatic_new_request_id": False}
        write_new(out / "FAILED.json", failure)
        raise


if __name__ == "__main__":
    main()
