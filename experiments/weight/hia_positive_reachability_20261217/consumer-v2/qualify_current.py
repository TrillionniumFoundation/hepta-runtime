#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Four bounded stdio sessions, supplied-policy support and one original-owner restore."""
import argparse
import copy
import datetime
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import time
import traceback
from mcp_fixture_client import Mcp

ROOT = Path("/home/qian-qi/.local/state/hepta-research/wsp6016-native-reachability-consumer-20261218-v1")
REACH = Path("/home/qian-qi/.local/state/hepta-research/wsp2a7-hia-positive-reachability-recovery-20261217-v1")
TRANSPORT = Path("/home/qian-qi/.local/state/hepta-research/wsp2a7-mcp-fit53-latest-transport-20261217-v1")
F32 = Path("/home/qian-qi/.local/state/hepta-research/wsp2a7-hia-f32-owner-20261217-v1/kernels")
ARTIFACT_ID = "wc1_5a1d712e2edfbfc812e6fd1f69dddc4e36bc061d02beafff7903b47faf2fe4f6"
CANDIDATE_SHA = "932b1783c795956621097a09a788be905522062d5b2371586381810e034eeac2"
PARENT_SHA = "4fb6dc02dfd1ed5f6c7622efbe61d0d7650dd195fa3d0a356a12c482eb14e429"
REAL_MANIFEST_SHA = "782438bca7aed16b4f4a3f64ba881a015d5145e7aa16251a78a6488e4cbcf223"
KERNEL_SHA = "6a57e6d469f9608c9be966c7ab629341d19ab6ad4c8f745bcb9f362789a3bab8"
HIA_SOURCE_SHA = "5a44e8fae688a46678cf44610a75661652d11f8178c9900673965dab7d31bc25"
COMPILER_CLOSURE_SHA = "4c6f28feef5fe9211087e97ea80890c4374362528b9ff173cc360390eeea85e4"
F32_PROFILE_SHA = "c2ac4c38ae57e9e092d308cedd4d3f39d7a71ea783b12d0bbc9155defdabea56"
F32_KERNEL_SHA = "3328b2689f05799479ad4f46ca501cf2d65038ce2d0747432cda6d7f2264420b"
IDENTITY = {
    "code_sha256": "5d98c6d62b8d2c56ccc192223bec595c3c692418401710f96d765af1b51ee83c",
    "data_manifest_sha256": "c34df0f5fac4f966f73b45c019f45a2c498d1c362bf2b99d6400750c6e59e791",
    "dependency_manifest_sha256": "7b4798ec3faabccedc2668030678d867a8f7593a0f553bdbcf5505fae166e692",
    "objective_sha256": "202bec78bee62913d845d619fb31fd7c11870f3749053a422d84037f0ea34e91",
    "tensor_map_sha256": "1550fdcff2d430bdf5d5e80c0aaff858af23da27928ca845308fe01b39e395ab",
}
OUT = ROOT / "qualification-v1"
sha = lambda b: hashlib.sha256(b).hexdigest()
canon = lambda v: (json.dumps(v, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

def put(path, value):
    raw = value if isinstance(value, bytes) else canon(value)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())

def read(path, digest=None, size=None):
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert tuple(getattr(before, k) for k in fields) == tuple(getattr(after, k) for k in fields)
    assert digest is None or sha(raw) == digest, str(path)
    assert size is None or len(raw) == size, str(path)
    return raw

class RpcRejected(Exception):
    def __init__(self, reply):
        self.reply = reply
        super().__init__(str(reply["error"]))

class RecordedMcp(Mcp):
    """Retain decoded UTF-8 stdout lines; this is not a raw OS byte capture."""
    def __init__(self, binary, config, log, ordinal):
        self.session_ordinal = ordinal
        self.observed = []
        super().__init__(binary, config, log)

    def request(self, method, params):
        self.sequence += 1
        seq = self.sequence
        wire = {"jsonrpc": "2.0", "id": seq, "method": method, "params": params}
        row = {"method": method, "id": seq, "sent": wire, "stdout_line_text": [],
               "stdout_capture_scope": "decoded UTF-8 text returned by the existing text-mode client"}
        self.send(wire)
        deadline = time.monotonic() + 120
        try:
            for _ in range(64):
                line = self.lines.get(timeout=max(0.001, deadline - time.monotonic()))
                if line is None:
                    raise RuntimeError("native MCP ended before replying")
                row["stdout_line_text"].append(line)
                reply = json.loads(line)
                if reply.get("id") == seq:
                    row["decoded_response"] = reply
                    if "error" in reply:
                        raise RpcRejected(reply)
                    return reply["result"]
            raise RuntimeError("too many unrelated notifications")
        finally:
            self.observed.append(row)
            put(OUT / ("session-%d/request-%03d.private.json" % (self.session_ordinal, seq)), row)

def guard_receipt(receipt, request, expected_bits, valid, compiled_pins):
    assert receipt["schema"] == "hepta.weight.cohort-positive-reachability.v1"
    assert receipt["support_scope"] == "support_of_supplied_policy"
    assert receipt["actions_provenance"] == "caller_supplied_not_actor_verified"
    for name in ["actor_reexecuted", "environment_law_authenticated", "probabilities_normalized",
                 "bellman_values_computed", "model_admission", "production_eligible",
                 "artifact_modified", "new_transaction_or_alpha_ledger"]:
        assert receipt[name] is False, name
    for name in ["new_actor_calls", "new_value_dp_calls", "new_quality_samples", "new_statistical_slots"]:
        assert receipt[name] == 0, name
    assert receipt["support_valid"] is valid and receipt["native_calls"] == 1
    assert receipt["input_unchanged"] and receipt["canaries_unchanged"]
    assert receipt["cohort_full_readback_before_and_after"] is True
    assert receipt["graph_sha256"] == request["graph_sha256"]
    assert receipt["declared_provenance"] == request["declared_provenance"]
    assert receipt["compiled_source_pins"] == compiled_pins
    compiled_raw = json.dumps(receipt["compiled_source_pins"], separators=(",", ":")).encode()
    assert receipt["implementation_sha256"] == sha(compiled_raw)
    assert receipt["cohort_subject"]["artifact_id"] == ARTIFACT_ID
    assert receipt["cohort_subject"]["target_sha256"] == CANDIDATE_SHA
    assert receipt["cohort_subject"]["identity"] == IDENTITY
    assert receipt["kernel"]["kernel_sha256"] == KERNEL_SHA
    assert receipt["kernel"]["profile_sha256"] == request["expected_profile_sha256"]
    assert receipt["kernel"]["hia_source_sha256"] == HIA_SOURCE_SHA
    assert receipt["kernel"]["compiler_closure_sha256"] == COMPILER_CLOSURE_SHA
    if valid:
        assert receipt["status"] == "support_computed"
        assert receipt["ffi_return_word_hex"] == "0000000000000000"
        assert bytes.fromhex(receipt["bitset_hex"]) == expected_bits
        assert receipt["bitset_sha256"] == sha(expected_bits)
        assert receipt["rejected_output_unchanged"] is None
    else:
        assert receipt["status"] == "graph_rejected"
        assert receipt["ffi_return_word_hex"] == "0000000000000001"
        assert receipt["bitset_hex"] is None and receipt["bitset_sha256"] is None
        assert receipt["rejected_output_unchanged"] is True

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--protocol-file", type=Path, required=True)
    parser.add_argument("--protocol-sha256", required=True)
    arg = parser.parse_args()
    protocol = json.loads(read(arg.protocol_file, arg.protocol_sha256))
    assert protocol["schema"] == "hepta.weight.reach-consumer.stdio-protocol.v1"
    assert protocol["status"] == "FROZEN_FOR_EXECUTION"
    read(Path(__file__), protocol["driver_sha256"])
    read(Path(__file__).with_name("mcp_fixture_client.py"), protocol["client_sha256"])
    os.umask(0o077)
    OUT.mkdir(mode=0o700, exist_ok=False)
    started = time.monotonic()
    calls, sessions, native_receipts = [], [], []
    result = {"passed": False, "model_admission": False, "production_eligible": False,
              "new_actor_calls": 0, "new_value_dp_calls": 0, "new_quality_samples": 0,
              "new_statistical_slots": 0, "new_patch_operations": 0}
    client = None
    owned_group = None
    try:
        parent_pid = os.getppid()
        assert Path("/proc/" + str(parent_pid) + "/exe").resolve() == Path("/usr/bin/timeout")
        assert os.getpgrp() == parent_pid
        owned_group = parent_pid
        put(OUT / "OUTER_GROUP.json", {"parent_pid": parent_pid, "process_group": os.getpgrp(),
            "cmdline_hex": Path("/proc/" + str(parent_pid) + "/cmdline").read_bytes().hex()})
        cpus = sorted(os.sched_getaffinity(0))
        os.sched_setaffinity(0, {cpus[-1]})
        resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
        resource.setrlimit(resource.RLIMIT_CPU, (180, 180))
        binary = Path(protocol["binary_path"])
        build = json.loads(read(ROOT / "build-v2/BUILD_RESULT.json", protocol["build_receipt_sha256"]))
        authority = json.loads(read(ROOT / "BUILD_CONTROLLER_ACCEPTANCE.json",
                                    protocol["build_controller_acceptance_sha256"]))
        assert build["passed"] and authority["qualified"]
        assert build["source_commit"] == protocol["source_commit"]
        assert build["formatted_source_manifest_sha256"] == protocol["formatted_source_manifest_sha256"]
        assert build["binary"]["path"] == str(binary)
        assert build["binary"]["sha256"] == protocol["binary_sha256"]
        binary_raw = read(binary, protocol["binary_sha256"])
        put(OUT / "executed-mcp", binary_raw)
        binary = OUT / "executed-mcp"
        binary.chmod(0o500)
        source_manifest = json.loads(read(ROOT / "FORMATTED_SOURCE_MANIFEST.json",
                                         protocol["formatted_source_manifest_sha256"]))
        for row in source_manifest["all_source_files"]:
            read(ROOT / "runtime" / row["path"], row["sha256"], row["bytes"])
        source_index = {row["path"]: row["sha256"] for row in source_manifest["all_source_files"]}
        compiled_pins = {name: source_index["src/mcp/" + path] for name, path in [
            ("consumer", "weight_reachability.rs"), ("trusted_loader", "weight_artifact_hia_patch.rs"),
            ("cohort_subject", "weight_artifact_cohort.rs"), ("artifact_owner", "weight_artifact.rs")]}
        old_parent = read(TRANSPORT / "inputs/robust_f32.safetensors", PARENT_SHA, 17592)
        original_dir = TRANSPORT / "output-v1/state/weight-artifacts-v1" / ARTIFACT_ID
        model = read(original_dir / "model.safetensors", CANDIDATE_SHA, 17592)
        original_manifest = read(original_dir / "manifest.json")
        saved = json.loads(original_manifest)
        assert saved["artifact_id"] == ARTIFACT_ID and saved["target_sha256"] == CANDIDATE_SHA
        assert saved["request"]["identity"] == IDENTITY and saved["request"]["expected_sha256"] == PARENT_SHA
        assert saved["parent_artifact_id"] is None
        # The original native owner revalidates its typed manifest ID. Preserve
        # the imported byte string; do not substitute a Python JSON ID scheme.
        state = OUT / "state"
        imported_dir = state / "weight-artifacts-v1" / ARTIFACT_ID
        imported_dir.mkdir(parents=True, mode=0o700)
        state.chmod(0o700)
        imported_dir.parent.chmod(0o700)
        put(imported_dir / "model.safetensors", model)
        put(imported_dir / "manifest.json", original_manifest)
        imported = {"model_sha256": sha(model), "manifest_sha256": sha(original_manifest)}
        put(OUT / "IMPORTED_IMMUTABLE_ARTIFACT.json", {
            "original_path": str(original_dir), "isolated_import_path": str(imported_dir),
            **imported, "original_bytes_preserved": True,
            "copied_original_journal": False, "replayed_old_request": False})
        real_raw = read(REACH / "REAL_INPUTS_FROZEN.json", REAL_MANIFEST_SHA)
        real = json.loads(real_raw)
        choices = [r for r in real["cases"] if r["name"] == "old_00__independent"]
        assert len(choices) == 1
        case = choices[0]
        assert case["candidate_sha256"] == CANDIDATE_SHA and case["expected_status"] == 0
        graph = read(REACH / case["path"], case["sha256"], case["bytes"])
        expected = read(REACH / case["expected_path"], case["expected_sha256"], case["output_bytes"])
        assert sha(expected) == "ad081eaa20fc0eee9abac803e610f06f35f8812d26915138b4674c580711522d"
        put(OUT / "SELECTED_SAVED_CASE.json", case)
        put(OUT / "graph.private.bin", graph)
        put(OUT / "expected.private.bin", expected)
        kernel = read(REACH / "qualification-v1/positive_reachability.so", KERNEL_SHA, 34472)
        put(OUT / "positive_reachability.so", kernel)
        profile = {"schema": "hepta.weight.hia-positive-reachability-profile.v1",
                   "abi": "hepta.weight.hia-positive-reachability.v1", "kernel_sha256": KERNEL_SHA,
                   "hia_source_sha256": HIA_SOURCE_SHA, "compiler_closure_sha256": COMPILER_CLOSURE_SHA,
                   "maximum_nodes": 4096, "maximum_edges": 16384,
                   "maximum_graph_bytes": 557120, "maximum_output_bytes": 512}
        profile_raw = canon(profile)
        put(OUT / "support.profile.json", profile_raw)
        bad_profile = dict(profile, maximum_nodes=2048)
        bad_profile_raw = canon(bad_profile)
        put(OUT / "unqualified.profile.json", bad_profile_raw)
        put(OUT / "unqualified.kernel", b"not the qualified HIA artifact\n")
        read(F32 / "f32_patch_batch.profile.json", F32_PROFILE_SHA)
        read(F32 / "f32_patch_batch.so", F32_KERNEL_SHA)
        base = {"state_dir": str(state), "controller_workspace_roots": [str(ROOT)],
                "hosts": {"fixture": {"ssh_target": "unused-never-contacted",
                    "remote_state_dir": str(OUT / "unused"), "allow_execute": False, "allow_write": False}},
                "weight_cohort_hia": {"profile_path": str(F32 / "f32_patch_batch.profile.json"),
                    "profile_sha256": F32_PROFILE_SHA, "kernel_path": str(F32 / "f32_patch_batch.so")}}
        installed = {"profile_path": str(OUT / "support.profile.json"), "profile_sha256": sha(profile_raw),
                     "kernel_path": str(OUT / "positive_reachability.so")}
        configs = {
            "qualified": dict(base, weight_reachability_hia=installed),
            "disabled": copy.deepcopy(base),
            "bad-profile": dict(base, weight_reachability_hia=dict(installed,
                profile_path=str(OUT / "unqualified.profile.json"), profile_sha256=sha(bad_profile_raw))),
            "bad-kernel": dict(base, weight_reachability_hia=dict(installed,
                kernel_path=str(OUT / "unqualified.kernel"))),
        }
        request = {"artifact_id": ARTIFACT_ID, "expected_sha256": CANDIDATE_SHA,
                   "expected_profile_sha256": sha(profile_raw), "cohort_identity": IDENTITY,
                   "graph_hex": graph.hex(), "graph_sha256": sha(graph),
                   "declared_provenance": {"input_manifest_sha256": REAL_MANIFEST_SHA,
                       "actions_sha256": case["original_actions_npy_sha256"],
                       "producer_source_sha256": "d50ba0be74f610e74dde482d998112bf619f44081bc07364219fe863d6c6335f"}}
        put(OUT / "SUPPORT_REQUEST.private.json", request)

        def unchanged():
            assert read(imported_dir / "model.safetensors", CANDIDATE_SHA) == model
            assert read(imported_dir / "manifest.json", imported["manifest_sha256"]) == original_manifest
            assert read(original_dir / "model.safetensors", CANDIDATE_SHA) == model
            assert read(original_dir / "manifest.json", imported["manifest_sha256"]) == original_manifest

        def close():
            nonlocal client
            if client is None:
                return
            closing = client
            client = None
            sessions[-1]["close_attempts"] = 1
            try:
                before = time.monotonic()
                summary = closing.close()
                summary["wall_seconds"] = time.monotonic() - before
                sessions[-1]["close"] = summary
                assert summary["graceful_exit"] and summary["process_returncode"] == 0
                assert summary["reader_joined"] and not closing.reader.is_alive()
                sessions[-1]["closed"] = True
            finally:
                put(OUT / ("session-%d/CLOSE.json" % len(sessions)), sessions[-1])

        def open_session(name):
            nonlocal client
            assert client is None and len(sessions) < 4
            ordinal = len(sessions) + 1
            config_path = OUT / ("session-%d/CONFIG.private.json" % ordinal)
            put(config_path, configs[name])
            sessions.append({"ordinal": ordinal, "config": name, "closed": False})
            client = RecordedMcp(binary, config_path, config_path.parent / "MCP.stderr", ordinal)
            assert client.p.poll() is None and os.getpgid(client.p.pid) == owned_group
            sessions[-1].update(pid=client.p.pid, initialization_completed=True)
            return client

        def call(label, name, arguments, refusal=None):
            assert len(calls) < 13
            entry = {"ordinal": len(calls) + 1, "label": label, "tool": name,
                     "session": len(sessions), "arguments": copy.deepcopy(arguments),
                     "expected_refusal": refusal is not None}
            calls.append(entry)
            try:
                try:
                    answer = client.request("tools/call", {"name": name, "arguments": arguments})
                    entry["result"] = answer
                    rejected = bool(answer.get("isError"))
                except RpcRejected as error:
                    answer = error.reply
                    entry["rpc_error"] = answer
                    rejected = True
                if refusal is not None:
                    assert rejected, (label, answer)
                    assert refusal in json.dumps(answer, sort_keys=True), (label, answer)
                    entry["matched_expected_refusal"] = True
                    return None
                assert not rejected, (label, answer)
                parsed = json.loads(answer["content"][0]["text"])
                entry["parsed"] = parsed
                return parsed
            finally:
                put(OUT / ("CALL_%02d.private.json" % entry["ordinal"]), entry)

        open_session("qualified")
        catalog = client.request("tools/list", {})
        names = ["weight_cohort_reachability", "weight_cohort_restore", "rea_inspect_model", "rea_read_model"]
        schemas = {x["name"]: x for x in catalog["tools"] if x["name"] in names}
        assert set(schemas) == set(names)
        schema = schemas["weight_cohort_reachability"]["inputSchema"]
        assert schema.get("additionalProperties") is False
        assert not any(key in schema["properties"] for key in ["path", "backend", "kernel_path", "profile_path"])
        put(OUT / "ACTUAL_SCHEMAS.json", schemas)
        receipt = call("saved-graph-support", "weight_cohort_reachability", request)
        guard_receipt(receipt, request, expected, True, compiled_pins)
        native_receipts.append(receipt)
        for label, field, value, refusal in [
            ("wrong-model", "expected_sha256", "cd" * 32, "retained identity mismatch"),
            ("wrong-graph-sha", "graph_sha256", "cd" * 32, "graph SHA256 mismatch"),
            ("forbidden-kernel-choice", "kernel_path", "/caller/not-used", "unknown field"),
            ("wrong-profile-assertion", "expected_profile_sha256", "cd" * 32, "profile assertion mismatch"),
        ]:
            wrong = copy.deepcopy(request)
            wrong[field] = value
            call(label, "weight_cohort_reachability", wrong, refusal)
        wrong = copy.deepcopy(request)
        wrong["cohort_identity"]["objective_sha256"] = "cd" * 32
        call("wrong-objective", "weight_cohort_reachability", wrong, "retained identity mismatch")
        invalid_graph = bytes([graph[0] ^ 1]) + graph[1:]
        invalid_request = dict(request, graph_hex=invalid_graph.hex(), graph_sha256=sha(invalid_graph))
        receipt = call("invalid-magic-native-rejection", "weight_cohort_reachability", invalid_request)
        guard_receipt(receipt, invalid_request, expected, False, compiled_pins)
        native_receipts.append(receipt)
        unchanged()
        assert not (state / "weight-cohort-journal-v1").exists()
        restore_id = sha(canon({"operation": "reach-consumer-new-owner-restore-v1",
                               "artifact_id": ARTIFACT_ID, "driver_protocol_sha256": arg.protocol_sha256}))
        restored = call("original-owner-restoration", "weight_cohort_restore",
                        {"request_id": restore_id, "artifact_id": ARTIFACT_ID})
        assert restored["sha256"] == PARENT_SHA and restored["source_sha256"] == CANDIDATE_SHA
        assert not restored["reused"] and not restored["source_modified"]
        assert not restored["incumbent_pointer_modified"] and not restored["production_eligible"]
        assert restored["hia_patch"]["identity"]["kernel_sha256"] == F32_KERNEL_SHA
        assert restored["hia_patch"]["identity"]["profile_sha256"] == F32_PROFILE_SHA
        restored_path = Path(restored["artifact_path"])
        assert restored_path.is_relative_to(state / "weight-artifacts-v1")
        assert read(restored_path, PARENT_SHA, 17592) == old_parent
        inspected = call("restored-inspection", "rea_inspect_model",
                         {"path": str(restored_path), "collection": "tensors", "limit": 4, "hash": "full"})
        assert inspected["tensor_count"] == 4 and inspected["source"]["full_sha256"] == PARENT_SHA
        inspected_source = inspected["source"]
        raw_read = call("restored-full-byte-readback", "rea_read_model",
                       {"path": str(restored_path), "expected_version": inspected_source["observed_version"],
                        "expected_header_sha256": inspected_source["header_sha256"],
                        "expected_full_sha256": PARENT_SHA, "offset": 0, "length": 17592})
        assert bytes.fromhex(raw_read["result"]["bytes_hex"]) == old_parent
        assert raw_read["result"]["sha256"] == PARENT_SHA
        put(OUT / "RESTORE_RECEIPT.json", restored)
        unchanged()
        close()
        for name, refusal in [("disabled", "installation is not configured"),
                              ("bad-profile", "qualified fixed kernel and ABI"),
                              ("bad-kernel", "kernel SHA256 mismatch")]:
            open_session(name)
            args = copy.deepcopy(request)
            if name == "bad-profile":
                args["expected_profile_sha256"] = sha(bad_profile_raw)
            call(name, "weight_cohort_reachability", args, refusal)
            close()
        assert len(calls) == 13 and len(sessions) == 4 and len(native_receipts) == 2
        unchanged()
        read(binary, protocol["binary_sha256"])
        for row in source_manifest["all_source_files"]:
            read(ROOT / "runtime" / row["path"], row["sha256"], row["bytes"])
        read(F32 / "f32_patch_batch.profile.json", F32_PROFILE_SHA)
        read(F32 / "f32_patch_batch.so", F32_KERNEL_SHA)
        assert not any(x == "numpy" or x == "torch" or x.startswith("weight_runtime") for x in sys.modules)
        result.update(passed=True, calls=len(calls), sessions=len(sessions),
                      native_support_calls=len(native_receipts), matching_saved_bitset=True,
                      expected_binding_or_config_refusals=8, native_semantic_refusals=1,
                      exact_parent_restore=True, copied_existing_artifact=True,
                      original_artifact_unchanged=True, fresh_restore_request_id=restore_id,
                      inferred_F32_owner_restore_calls=1, F32_call_count_independently_instrumented=False,
                      candidate_sha256=CANDIDATE_SHA, restored_parent_sha256=PARENT_SHA,
                      graph_scope="one frozen old_00 independent graph for the saved A3 policy only",
                      actions_provenance="caller_supplied_not_actor_verified")
    except BaseException as error:
        result.update(error=repr(error), traceback=traceback.format_exc())
    finally:
        if client is not None:
            try:
                sessions[-1]["close_attempts"] = 1
                before = time.monotonic()
                close_result = client.close()
                sessions[-1]["close"] = dict(close_result, wall_seconds=time.monotonic() - before)
                assert close_result["graceful_exit"]
                sessions[-1]["closed"] = True
            except BaseException as error:
                result.update(passed=False, close_error=repr(error), close_traceback=traceback.format_exc())
        result["wall_seconds"] = time.monotonic() - started
        result["observed_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        put(OUT / "MCP_SESSIONS.json", sessions)
        put(OUT / "NATIVE_SUPPORT_RECEIPTS.json", native_receipts)
        put(OUT / "RESULT.json", result)
        print(json.dumps(result, sort_keys=True), flush=True)
    if not result["passed"] and owned_group is not None:
        os.killpg(owned_group, signal.SIGTERM)
        time.sleep(1)
    return 0 if result["passed"] else 3

if __name__ == "__main__":
    raise SystemExit(main())
