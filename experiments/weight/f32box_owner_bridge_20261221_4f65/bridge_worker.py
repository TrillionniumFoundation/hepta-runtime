#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One actual native-planner -> MCP-owner synthetic rejection/restore chain."""
import ctypes
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import struct
import sys
import time
import traceback

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "source"))
from mcp_fixture_client import Mcp, pin_binary, verify_binary
import cohort_episode_fixture as provider


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def write(path, value):
    raw = value if isinstance(value, bytes) else canonical(value)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def pinned_files(root, protocol):
    for pin in protocol["files"]:
        path = root / pin["path"]
        need(path.resolve() == path and path.is_file() and path.stat().st_nlink == 1, "single-link frozen file")
        raw = path.read_bytes()
        need(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"], "frozen pin " + pin["path"])


class Guarded:
    def __init__(self, raw):
        self.size = len(raw)
        self.prefix, self.suffix = b"\x39"*64, b"\xc7"*64
        self.before = self.prefix + raw + self.suffix
        self.buffer = (ctypes.c_ubyte * len(self.before)).from_buffer_copy(self.before)
        self.pointer = ctypes.addressof(self.buffer) + 64

    def data(self):
        return bytes(self.buffer)[64:64+self.size]

    def unchanged(self):
        return bytes(self.buffer) == self.before

    def guarded(self):
        raw = bytes(self.buffer)
        return raw[:64] == self.prefix and raw[-64:] == self.suffix


class RecordedMcp(Mcp):
    def __init__(self, binary, config, output):
        self.output, self.rpc_count, self.tool_names = output, 0, []
        super().__init__(binary, config, output / "MCP.stderr.log")

    def request(self, method, params):
        self.rpc_count += 1
        ordinal = self.rpc_count
        if method == "tools/call":
            self.tool_names.append(params["name"])
        write(self.output / ("RPC_%02d.request.json" % ordinal), {"method": method, "params": params})
        result = super().request(method, params)
        write(self.output / ("RPC_%02d.response.json" % ordinal), result)
        return result


def execute(protocol, output):
    started = time.monotonic()
    inputs = HERE / "inputs"
    expected = json.loads((inputs / "EXPECTED_SUMMARY.json").read_bytes())
    rows = json.loads((inputs / "PLAN_ROWS.json").read_bytes())
    patch_template = json.loads((inputs / "PATCH_EXPECTED.json").read_bytes())
    profile = json.loads((HERE / "installation/patch.profile.json").read_bytes())
    profile_sha = sha((HERE / "installation/patch.profile.json").read_bytes())
    kernel_identity = {key: profile[key] for key in ("abi", "kernel_sha256", "hia_source_sha256",
                                                    "compiler_closure_sha256", "lower_f32_word", "upper_f32_word")}
    kernel_identity["profile_sha256"] = profile_sha
    parent = (inputs / "PARENT.safetensors").read_bytes()
    data_at = 8 + struct.unpack_from("<Q", parent)[0]
    parent_stat = (inputs / "PARENT.safetensors").stat()
    host_profile = {"platform": platform.platform(), "machine": platform.machine(),
        "python": sys.version, "python_executable": sys.executable,
        "cpu_affinity": sorted(os.sched_getaffinity(0)), "nice": os.getpriority(os.PRIO_PROCESS, 0),
        "rlimit_cpu": list(resource.getrlimit(resource.RLIMIT_CPU)),
        "rlimit_as": list(resource.getrlimit(resource.RLIMIT_AS))}
    write(output / "HOST_PROFILE.json", host_profile)
    need(host_profile["machine"] == "x86_64" and host_profile["cpu_affinity"] == protocol["cpu_affinity"]
         and host_profile["nice"] >= protocol["nice"]
         and host_profile["rlimit_cpu"] == [protocol["per_process_cpu_seconds"]]*2
         and host_profile["rlimit_as"] == [protocol["per_process_address_space_bytes"]]*2, "observed host resource contract")
    need(provider.COUNTERS == {"episodes": 0, "forwards": 0, "checkpoint_parses": 0}, "no earlier synthetic evaluation")
    pinned_files(HERE, protocol)
    binary, binary_sha, binary_stat = pin_binary(Path(protocol["runtime_binary_source"]), output)
    need(binary_sha == protocol["runtime_binary_sha256"] and binary.stat().st_nlink == 1, "actual executed runtime identity")
    write(output / "EXECUTED_BINARY.json", {"path": str(binary), "sha256": binary_sha,
          "bytes": binary.stat().st_size, "link_count": binary.stat().st_nlink, "mode": oct(binary.stat().st_mode & 0o777)})
    wire = (inputs / "PLANNER_INPUT.bin").read_bytes()
    binding = (inputs / "PLANNER_EXPECTED_HEADER.bin").read_bytes()
    need(sha(wire[256:]) == wire[224:256].hex() and binding == wire[:256], "host-frozen body/header binding")
    g, b, o = Guarded(wire), Guarded(binding), Guarded(b"\xa5"*101312)
    libc = ctypes.CDLL(None)
    get_env, set_env = libc.fegetenv, libc.fesetenv
    get_env.argtypes = set_env.argtypes = [ctypes.c_void_p]
    get_env.restype = set_env.restype = ctypes.c_int

    def environment():
        value = (ctypes.c_ubyte * 32)()
        need(get_env(ctypes.addressof(value)) == 0, "fegetenv")
        return bytes(value)

    handle = ctypes.CDLL(str(HERE / "installation/planner.so"), mode=os.RTLD_NOW | os.RTLD_LOCAL)
    native = handle.hia_f32_box_project_v1
    native.argtypes, native.restype = [ctypes.c_void_p, ctypes.c_uint64]*3, ctypes.c_uint64
    write(output / "PLANNER_CALL_INTENT.json", {"ordinal": 1, "input_sha256": sha(wire), "native_call_cap": 1})
    before = environment()
    return_word = int(native(g.pointer, g.size, b.pointer, b.size, o.pointer, o.size))
    after = environment()
    restore_env = (ctypes.c_ubyte * 32).from_buffer_copy(before)
    need(set_env(ctypes.addressof(restore_env)) == 0, "restore caller floating environment")
    restored_env = environment()
    raw = o.data()
    write(output / "PLANNER_OUTPUT.bin", raw)
    controls = [{"mxcsr": struct.unpack_from("<I", v, 28)[0],
                 "x87_control_word": struct.unpack_from("<H", v)[0]} for v in (before, after, restored_env)]
    native_record = {"return_word": return_word, "full_expected_bytes_equal": raw == (inputs / "PLANNER_EXPECTED_OUTPUT.bin").read_bytes(),
        "input_and_header_unchanged": g.unchanged() and b.unchanged(),
        "canaries_unchanged": g.guarded() and b.guarded() and o.guarded(),
        "controls_unchanged": controls[0] == controls[1] == controls[2], "controls": controls,
        "fenv_hex": [v.hex() for v in (before, after, restored_env)], "output_sha256": sha(raw),
        "coordinates": struct.unpack_from("<Q", raw, 16)[0], "clipped": struct.unpack_from("<Q", raw, 24)[0],
        "search_steps": struct.unpack_from("<Q", raw, 232)[0]}
    write(output / "PLANNER_RECEIPT.json", native_record)
    need(return_word == 0 and all(native_record[k] for k in ["full_expected_bytes_equal", "input_and_header_unchanged",
         "canaries_unchanged", "controls_unchanged"]), "native projection result")
    by_name, norms = {}, {}
    box_checks = []
    for i, row in enumerate(rows):
        values = struct.unpack_from("<12Q", raw, 3008+96*i)
        ordinal, old, stored = values[0], values[1], values[5]
        need(ordinal == i and old == row["parent_word"] and stored <= 0xffffffff, "actual native coordinate mapping")
        tensor_offset = provider.TENSOR_MAP[row["tensor_name"]]["data_offsets"][0]
        original = parent[data_at + tensor_offset + 4*row["index"]:data_at + tensor_offset + 4*row["index"]+4]
        need(original == struct.pack("<I", old), "actual parent-to-native binding")
        replacement = struct.pack("<I", stored)
        pvalue = Fraction.from_float(struct.unpack("<f", original)[0])
        qvalue = Fraction.from_float(struct.unpack("<f", replacement)[0])
        eta = Fraction.from_float(struct.unpack("<d", struct.pack("<Q", row["eta_word"]))[0])
        need(abs(qvalue-pvalue) <= eta, "actual output exact coordinate box")
        norms[row["tensor_name"]] = norms.get(row["tensor_name"], Fraction()) + (qvalue-pvalue)**2
        by_name.setdefault(row["tensor_name"], []).append({"index": row["index"], "expected_hex": original.hex(),
                                                         "replacement_hex": replacement.hex()})
        box_checks.append({"ordinal": i, "absolute_change": str(abs(qvalue-pvalue)), "eta": str(eta)})
    need(all(n <= Fraction(9, 16) for n in norms.values()) and sum(norms.values()) <= 1, "separate exact parent L2 check")
    patch_request = dict(patch_template)
    patch_request["members"] = [{"tensor_name": name, "edits": sorted(edits, key=lambda e:e["index"]),
                                  "maximum_update_l2_norm": .75} for name, edits in sorted(by_name.items())]
    need(patch_request == patch_template, "actual native output gives complete frozen request")
    write(output / "ACTUAL_PATCH_REQUEST.json", patch_request)
    write(output / "EXACT_BUDGET.json", {"box_checks": box_checks,
          "member_squared": {k: str(v) for k, v in norms.items()}, "global_squared": str(sum(norms.values())),
          "six_parameter_parent_center": True, "independent_R4_claim": False})
    state = Path(protocol["remote_root"]) / "execution/state"
    need(not (state / "weight-artifacts-v1").exists() and not (state / "weight-cohort-journal-v1").exists(), "fresh isolated owner stores")
    client = None
    closed = None
    try:
        client = RecordedMcp(binary, inputs / "RUNTIME_CONFIG.json", output)
        catalog = client.request("tools/list", {})
        names = {t["name"] for t in catalog["tools"]}
        need(set(protocol["mcp_tool_order"]) <= names, "all original production MCP tools registered")

        def receipt(value, source_sha, target_sha):
            need(value["schema"] == "hepta.weight.native-cohort-receipt.v1", "owner receipt schema")
            need(value["source_sha256"] == source_sha and value["sha256"] == target_sha, "owner source/target")
            need(value["members"] == 2 and value["changed_bytes"] == expected["changed_storage_bytes"], "both tensor changes")
            need(value["all_members_verified"] and value["global_budget"]["within_budget"], "original owner admission")
            need(value["hia_patch"]["identity"] == kernel_identity and value["hia_patch"]["batch_records"] == 4
                 and value["hia_patch"]["ffi_return_word"] == 0, "actual original native patch backend")
            for field in ["source_modified", "incumbent_pointer_modified", "production_eligible", "behavior_evaluated", "reused"]:
                need(value[field] is False, "owner limited scope " + field)

        def read_complete(artifact_id, source_sha, target_sha, restoration_of, restored_sha):
            need(re.fullmatch(r"wc1_[0-9a-f]{64}", artifact_id) is not None, "owner-generated artifact ID")
            result = client.call("weight_cohort_complete_subject", {"artifact_id": artifact_id})
            need(result["schema"] == "hepta.weight.cohort-complete-evaluation-subject.v1", "complete schema")
            subject = result["subject"]
            need(subject["artifact_id"] == artifact_id and subject["identity"] == patch_request["identity"], "complete owner/identity")
            need(subject["source_sha256"] == source_sha and subject["target_sha256"] == target_sha
                 and result["reconstructed_source_sha256"] == source_sha, "complete target and inverse digest")
            need(subject["restoration_of"] == restoration_of and subject["restored_source_sha256"] == restored_sha, "restore lineage")
            need(subject["production_eligible"] is False and all(result[k] is False for k in
                 ["behavior_evaluated", "scope_admitted", "production_eligible"]), "complete readback is not quality")
            need([m["tensor_name"] for m in result["members"]] == ["bias", "weight"], "complete two-member set")
            for member in result["members"]:
                name = member["tensor_name"]
                shape = [str(v) for v in provider.TENSOR_MAP[name]["shape"]]
                indices = [e["index"] for e in by_name[name]]
                offset = data_at + provider.TENSOR_MAP[name]["data_offsets"][0]
                length = 8 if name == "bias" else 16
                need(member["dtype"] == "F32" and member["shape_decimal"] == shape
                     and member["requested_indices"] == indices and member["tensor_file_offset"] == offset
                     and member["tensor_byte_length"] == length and member["source_size_bytes"] == len(parent)
                     and member["maximum_update_l2_norm"] == .75, "complete descriptor")
                need(member["verified_elements"] == [{"index": i, "file_offset": offset+4*i} for i in indices], "complete exact offsets")
            path = state / "weight-artifacts-v1" / artifact_id / "model.safetensors"
            need(Path(subject["artifact_path"]) == path and path.resolve() == path and path.stat().st_nlink == 1, "confined actual artifact")
            before_stat = path.stat()
            content = path.read_bytes()
            after_stat = path.stat()
            fields = ["st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns"]
            need(all(getattr(before_stat, k) == getattr(after_stat, k) for k in fields), "stable full actual read")
            need(len(content) == len(parent) and sha(content) == target_sha, "full actual artifact digest")
            manifest = json.loads(path.with_name("manifest.json").read_bytes())
            need(manifest["hia_patch"]["identity"] == kernel_identity, "retained original HIA identity")
            return result, content, manifest

        candidate_receipt = client.call("weight_cohort_patch", patch_request)
        receipt(candidate_receipt, expected["parent_sha256"], expected["candidate_sha256"])
        write(output / "PATCH_RECEIPT.json", candidate_receipt)
        candidate_id = candidate_receipt["artifact_id"]
        candidate_subject, candidate, candidate_manifest = read_complete(candidate_id,
                expected["parent_sha256"], expected["candidate_sha256"], None, None)
        need(candidate_manifest["request"] == patch_request, "actual retained manifest has the exact generated request")
        need(candidate == (inputs / "CANDIDATE_EXPECTED.safetensors").read_bytes(), "every actual candidate byte")
        write(output / "BRIDGE_CAUSAL_BINDING.json", {
            "schema": "hepta.weight.synthetic-planner-owner-binding.v1",
            "planner_input_sha256": sha(wire), "planner_output_sha256": sha(raw),
            "actual_patch_request_sha256": sha(canonical(patch_request)),
            "candidate_artifact_id": candidate_id, "candidate_sha256": sha(candidate),
            "owner_manifest_sha256": sha(Path(candidate_receipt["manifest_path"]).read_bytes()),
            "complete_member_manifest_sha256": candidate_subject["complete_member_manifest_sha256"],
            "native_patch_record_bytes_sha256": candidate_receipt["hia_patch"]["record_bytes_sha256"],
            "binding_owner": "frozen qualification controller; unchanged owner does not authenticate planner semantics"})
        write(output / "CANDIDATE_COMPLETE.json", candidate_subject)
        write(output / "CANDIDATE_ACTUAL.safetensors", candidate)
        utilities = {"baseline": [provider.episode(parent, s) for s in protocol["seed_parities"]],
                     "candidate": [provider.episode(candidate, s) for s in protocol["seed_parities"]]}
        gain = Fraction(sum(utilities["candidate"]) - sum(utilities["baseline"]), 2)
        accepted = all(c >= p for p, c in zip(utilities["baseline"], utilities["candidate"])) and gain >= 0
        quality = {"schema": "hepta.weight.synthetic-exhaustive-quality.v1", "candidate_artifact_id": candidate_id,
                   "candidate_sha256": sha(candidate), "utilities": utilities, "exact_mean_gain": str(gain),
                   "accepted": accepted, "decision": "accept" if accepted else "reject_and_restore",
                   "exhaustive_parity_fixture": True, "statistical_admission": False, "production_eligible": False}
        write(output / "QUALITY_DECISION.json", quality)
        need(utilities["baseline"] == [1, 1] and utilities["candidate"] == [0, 0] and not accepted, "actual fixed quality rejection")
        # The computed quality decision causes restoration; no receipt is simulated.
        if not accepted:
            restore_request = {"request_id": protocol["restore_request_id"], "artifact_id": candidate_id}
            write(output / "ACTUAL_RESTORE_REQUEST.json", restore_request)
            restored_receipt = client.call("weight_cohort_restore", restore_request)
        else:
            raise RuntimeError("frozen negative case unexpectedly accepted")
        receipt(restored_receipt, expected["candidate_sha256"], expected["parent_sha256"])
        write(output / "RESTORE_RECEIPT.json", restored_receipt)
        restored_id = restored_receipt["artifact_id"]
        restored_subject, restored, restored_manifest = read_complete(restored_id,
                expected["candidate_sha256"], expected["parent_sha256"], candidate_id, expected["parent_sha256"])
        inverse = json.loads(canonical(patch_request))
        inverse["request_id"] = protocol["restore_request_id"]
        inverse["path"] = candidate_receipt["artifact_path"]
        inverse["expected_sha256"] = expected["candidate_sha256"]
        for member in inverse["members"]:
            for edit in member["edits"]:
                edit["expected_hex"], edit["replacement_hex"] = edit["replacement_hex"], edit["expected_hex"]
        need(restored_manifest["request"] == inverse, "retained restore is exact inverse of native-derived request")
        need(restored_id != candidate_id and restored == parent, "complete exact restoration into separate immutable artifact")
        write(output / "RESTORED_COMPLETE.json", restored_subject)
        write(output / "RESTORED_ACTUAL.safetensors", restored)
        restored_utilities = [provider.episode(restored, s) for s in protocol["seed_parities"]]
        need(restored_utilities == [1, 1], "actual restored model behavior")
        need((state / "weight-artifacts-v1" / candidate_id / "model.safetensors").read_bytes() == candidate, "rejected candidate retained unchanged")
        need(client.tool_names == protocol["mcp_tool_order"], "four exact production tool calls")
        artifacts = sorted(p.name for p in (state / "weight-artifacts-v1").iterdir() if p.is_dir())
        need(artifacts == sorted([candidate_id, restored_id]), "two artifacts; no pending publication")
        journals = [p for p in (state / "weight-cohort-journal-v1").iterdir() if p.is_dir()]
        need(len(journals) == 2, "two original owner journals")
        journal_records = []
        for journal in sorted(journals):
            intent = json.loads((journal / "intent.json").read_bytes())
            outcome = json.loads((journal / "outcome.json").read_bytes())
            need(outcome["all_members_verified"] is True and outcome["intent"] == intent, "completed original owner intent/outcome")
            manifest_path = state / "weight-artifacts-v1" / intent["artifact_id"] / "manifest.json"
            need(sha(manifest_path.read_bytes()) == intent["manifest_sha256"], "journal commits actual manifest")
            journal_records.append({"name": journal.name, "intent": intent, "outcome": outcome})
        write(output / "OWNER_JOURNALS.json", journal_records)
    finally:
        if client is not None:
            closed = client.close()
            write(output / "EOF_RESULT.json", closed)
    need(closed and closed["graceful_exit"], "normal MCP EOF success")
    verify_binary(binary, binary_sha, binary_stat)
    pinned_files(HERE, protocol)
    need((inputs / "PARENT.safetensors").read_bytes() == parent and
         (inputs / "PARENT.safetensors").stat().st_mtime_ns == parent_stat.st_mtime_ns, "original parent unchanged")
    need(provider.COUNTERS == {"episodes": 6, "forwards": 10, "checkpoint_parses": 6}, "bounded actual synthetic evaluation")
    return {"status": "PASS", "execution_key": protocol["execution_key"], "runtime_binary_sha256": binary_sha,
        "native_planner_calls": 1, "native_patch_calls_from_owner_receipts": 2, "mcp_processes": 1,
        "hia_kernel_calls_total": 3,
        "descriptor_parser_workers_success_path_source_derived": 8,
        "descriptor_parser_observability": "source-derived and successful-receipt-implied; no direct process-spawn instrumentation",
        "cost_accounting": "wait4 includes reaped descendants; parser CPU is not added again",
        "mcp_tool_calls": client.tool_names, "synthetic_candidate_count": 1, "synthetic_owner_artifacts": 2,
        "candidate_artifact_id": candidate_id, "restored_artifact_id": restored_id,
        "planner_receipt": native_record, "quality": quality, "restored_utilities": restored_utilities,
        "parent_global_l2_squared": str(sum(norms.values())), "same_native_patch_profile_restoration": True,
        "complete_restored_bytes_equal_parent": True, "frozen_inputs_unchanged": True, "normal_EOF": closed,
        "synthetic_counters": dict(provider.COUNTERS), "scientific_model_calls": 0, "scientific_model_candidates": 0,
        "training_calls": 0, "new_holdout": 0, "native_compilations": 0, "rust_builds": 0,
        "statistical_admission": False, "production_eligible": False, "production_pointer_changed": False,
        "wall_seconds_worker": time.monotonic()-started}


def main():
    output = Path(sys.argv[1]).resolve()
    output.mkdir(mode=0o700, exist_ok=False)
    protocol = json.loads((HERE / "PROTOCOL_FROZEN.json").read_bytes())
    try:
        result = execute(protocol, output)
    except BaseException as exc:
        result = {"status": "FAIL_OR_UNKNOWN", "execution_key": protocol["execution_key"],
                  "error_type": type(exc).__name__, "error": str(exc), "traceback": traceback.format_exc(),
                  "retry_performed": False, "restoration_claimed": False, "production_eligible": False,
                  "synthetic_counters": dict(provider.COUNTERS)}
    write(output / "RESULT.json", result)
    print(json.dumps({"status": result["status"], "result_sha256": sha((output / "RESULT.json").read_bytes())}), flush=True)
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
