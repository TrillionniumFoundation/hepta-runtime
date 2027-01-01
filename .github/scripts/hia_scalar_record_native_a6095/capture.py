"""Read and alias selected complete original cold/Native1 records; no execution.

The native artifact retains every original report, raw stage and archive.
This reader never substitutes its summary for an original qualifier result.
"""
from __future__ import annotations
import argparse
import base64
import re
import struct
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import stat
import sys
import time

ALIASES = {'cold-report.json': 'hia-cold.json', 'cold-request.json': 'hia-cold.cold/request.json', 'cold-owner.json': 'hia-cold.cold/process-owner.json', 'cold-owner-request.json': 'hia-cold.cold/process-owner.json.request.json', 'cold-owner.stdout': 'hia-cold.cold/process-owner.json.stdout.log', 'cold-owner.stderr': 'hia-cold.cold/process-owner.json.stderr.log', 'cold-qualification.stdout': 'hia-cold.cold/stdout.log', 'cold-qualification.stderr': 'hia-cold.cold/stderr.log', 'cold-phase-index.json': 'hia-cold.cold/qualification.evidence/phase-index.json', 'record-native-result.json': 'hia-scalar-record-pipeline/native-result.json', 'record-cold-report.json': 'hia-scalar-record-pipeline/cold-report.json', 'record-operator.json': 'hia-scalar-record-pipeline/operator.json', 'record-operator-inputs.json': 'hia-scalar-record-pipeline/operator-inputs.json', 'record-original-structured.json': 'hia-scalar-record-pipeline/original-structured.json', 'record-canonical-structured.json': 'hia-scalar-record-pipeline/canonical-structured.json', 'record-positive-lowering.capture.json': 'hia-scalar-record-pipeline/positive-lowering.capture.json', 'record-positive-lowering.stdout': 'hia-scalar-record-pipeline/positive-lowering.stdout', 'record-positive-lowering.stderr': 'hia-scalar-record-pipeline/positive-lowering.stderr', 'record-positive-lowering.result.json': 'hia-scalar-record-pipeline/positive-lowering.result.json', 'record-positive-pipeline.capture.json': 'hia-scalar-record-pipeline/positive-pipeline.capture.json', 'record-positive-pipeline.stdout': 'hia-scalar-record-pipeline/positive-pipeline.stdout', 'record-positive-pipeline.stderr': 'hia-scalar-record-pipeline/positive-pipeline.stderr', 'record-native-lowered-primitive.json': 'hia-scalar-record-pipeline/native-lowered-primitive.json', 'record-primitive-vm-oracle.json': 'hia-scalar-record-pipeline/primitive-vm-oracle.json', 'record-negative-original-structured.json': 'hia-scalar-record-pipeline/negative-original-structured.json', 'record-negative-lowering.capture.json': 'hia-scalar-record-pipeline/negative-lowering.capture.json', 'record-negative-lowering.stdout': 'hia-scalar-record-pipeline/negative-lowering.stdout', 'record-negative-lowering.stderr': 'hia-scalar-record-pipeline/negative-lowering.stderr', 'record-native-owner-builds--custody.json': 'hia-scalar-record-pipeline/native-owner-builds/custody.json', 'record-primitive-pipeline--build.json': 'hia-scalar-record-pipeline/primitive-pipeline/build.json', 'record-public-output--core.o': 'hia-scalar-record-pipeline/public-output/core.o', 'record-public-output--workspace.receipt.json': 'hia-scalar-record-pipeline/public-output/workspace.receipt.json'}
OPTIONAL_ALIASES = {'record-failure-lowering.capture.json': 'hia-scalar-record-pipeline/failure-lowering.capture.json', 'record-failure-lowering.stdout': 'hia-scalar-record-pipeline/failure-lowering.stdout', 'record-failure-lowering.stderr': 'hia-scalar-record-pipeline/failure-lowering.stderr', 'record-failure-original-structured.json': 'hia-scalar-record-pipeline/failure-original-structured.json', 'record-failure-pipeline.capture.json': 'hia-scalar-record-pipeline/failure-pipeline.capture.json', 'record-native-owner-builds--failure-custody.json': 'hia-scalar-record-pipeline/native-owner-builds/failure-custody.json'}
NATIVE_ID = 'tests.test_hia_scalar_record_pipeline_source.ScalarRecordPipelineNativeTests.test_actual_original_record_lowering_object_and_native_field_refusal'
FAMILIES = ("capacity", "cfg", "elf", "chain", "owned", "bulk", "loan", "resource", "tail",
            "select", "effects", "multi", "keyword", "signed", "scalar-casts", "explicit-traps", "cli", "names", "exports")
SUPERVISOR_GIT = "edb13a84224a58f2d79bca5b95eba22dd8b19573"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def save(path, raw):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def metadata(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def observe_tool(path):
    """Observe external host bytes; do not chmod or claim sealed-input custody."""
    actual = path.resolve(strict=True)
    descriptor = os.open(actual, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 64 << 20:
            raise ValueError("bounded regular host tool required")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read((64 << 20) + 1)
        if (len(raw) != before.st_size or metadata(before) != metadata(os.fstat(descriptor))
                or metadata(before) != metadata(actual.stat(follow_symlinks=False))
                or path.resolve(strict=True) != actual):
            raise ValueError("host tool changed during observation")
        return {"requested_path": str(path), "actual_path": str(actual), "metadata": list(metadata(before)), **pin(raw)}
    finally:
        os.close(descriptor)


def native_observation(root, evidence, expected_sources, sup, left):
    """Join retained original records only. Import no product and run no image."""
    def require(condition, message):
        if not condition:
            raise ValueError(message)
    def raw(name):
        left()
        return sup.read_stable(evidence / ("record-" + name.replace("/", "--")), 4 << 20)[0]
    def document(name):
        return json.loads(raw(name))
    terminal = json.loads(sup.read_stable(evidence / "native1.terminal.json", 1 << 20)[0])
    require(terminal.get("observed_exit_code") == 0 and terminal.get("command_attempts") == 1,
            "original Native1 shell was not successful")
    # The existing supervisor's plural-only Source stderr helper is not suitable
    # for unittest's singular 'Ran 1 test'. This is a read-only Native1 parser;
    # the original no-skip run_hia_unittest_gate remains the execution authority.
    stderr = sup.read_stable(evidence / "native1.stderr", 4 << 20)[0].decode("utf-8", "strict")
    ids = re.findall(r"^(test_[a-z0-9_]+) \(([^()]+)\) \.\.\. ok$", stderr, re.MULTILINE)
    require(ids == [(NATIVE_ID.rsplit(".", 1)[1], NATIVE_ID)]
            and len(re.findall(r"^Ran 1 test in [0-9.]+s$", stderr, re.MULTILINE)) == 1
            and stderr.rstrip().endswith("\nOK"), "exact original Native1 ID/terminal missing")
    result = document("native-result.json")
    require(result.get("schema") == "hepta.hia.scalar-record-source-native-integration.v1"
            and result.get("status") == "ACTUAL_NATIVE_RECORD_OBJECT_AND_FIELD_REFUSAL_PASS"
            and result.get("source_manifest") == expected_sources
            and result.get("public_call_deadline_seconds") == 20
            and result.get("negative_call_is_separate_same_budget") is True,
            "original Native1 result/source/budget differs")
    for name in ("generated_object_executed", "machine_refinement_proved",
                 "whole_Core_or_nominal_language_qualified", "Agent_MCP_integrated", "installed_worker_qualified"):
        require(result.get(name) is False, "Native1 scope flag differs: " + name)
    require(result.get("hosted_transport_and_primitive_admission_remain") is True,
            "hosted custody/admission scope missing")
    original, canonical, primitive = raw("original-structured.json"), raw("canonical-structured.json"), raw("native-lowered-primitive.json")
    require(json.loads(original) == json.loads(canonical), "original/canonical structured documents differ")
    operator_raw = raw("operator.json"); operator = json.loads(operator_raw)
    require(operator.get("source_manifest") == expected_sources
            and set(operator.get("selectors", {})) == {"types", "helpers", "functions", "constructor", "outer"}
            and pin(operator_raw)["sha256"] == result.get("operator_sha256"), "exact five-owner operator differs")
    require(raw("cold-report.json") == sup.read_stable(evidence / "cold-report.json", 4 << 20)[0]
            and result.get("cold_report_sha256") == pin(raw("cold-report.json"))["sha256"],
            "Native1 cold input does not equal this run's original cold report")
    lowered = document("positive-lowering.result.json")
    require(lowered.get("status") == "NATIVE_SCALAR_RECORD_LOWERED"
            and lowered.get("input_sha256") == pin(original)["sha256"]
            and lowered.get("input_bytes") == len(original)
            and lowered.get("structured_sha256") == pin(canonical)["sha256"]
            and lowered.get("primitive_core", "").encode() == primitive
            and lowered.get("primitive_sha256") == pin(primitive)["sha256"]
            and lowered.get("operator_sha256") == pin(operator_raw)["sha256"]
            and lowered.get("hosted_lowering_calls") == 0
            and lowered.get("primitive_admission_rechecked") is True
            and lowered.get("generated_object_executed") is False
            and lowered.get("machine_refinement_proved") is False,
            "original native lowering result/input/primitive link differs")
    counts = lowered.get("native_transport_calls", {})
    require(set(counts) == {"constructor", "types", "functions", "outer"}
            and all(type(n) is int and n > 0 for n in counts.values())
            and result.get("native_transport_calls") == counts and result.get("hosted_lowering_calls") == 0,
            "actual native transport count observations missing")
    loaded = lowered.get("loaded_source_sha256", {})
    require(type(loaded) is dict and bool(loaded)
            and all(expected_sources.get(p) == digest for p, digest in loaded.items()),
            "native child loaded sources differ from complete source authority")
    def stream_join(prefix, input_raw, rc):
        c = document(prefix + ".capture.json")
        out, err = raw(prefix + ".stdout"), raw(prefix + ".stderr")
        require(c.get("returncode") == rc and c.get("stdin_sha256") == pin(input_raw)["sha256"]
                and c.get("stdin_prepared_bytes") == len(input_raw)
                and c.get("stdout_snapshot_complete") is True and c.get("stderr_snapshot_complete") is True
                and c.get("stdout_snapshot_bytes") == len(out) and c.get("stderr_snapshot_bytes") == len(err)
                and base64.b64decode(c["stdout_base64"], validate=True) == out
                and base64.b64decode(c["stderr_base64"], validate=True) == err,
                "complete original lowering stream/capture differs: " + prefix)
        return c, out, err
    positive_capture, positive_out, positive_err = stream_join("positive-lowering", original, 0)
    require(json.loads(positive_out) == lowered and not positive_err, "positive original child output differs")
    obj, receipt_raw = raw("public-output/core.o"), raw("public-output/workspace.receipt.json")
    receipt = json.loads(receipt_raw); pipe = document("positive-pipeline.capture.json")
    require(len(obj) >= 64 and obj[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", obj, 16) == (1, 62)
            and raw("positive-pipeline.stdout") == obj and not raw("positive-pipeline.stderr")
            and receipt.get("capture") == pipe and pipe.get("returncode") == 0
            and pipe.get("stdout_sha256") == pin(obj)["sha256"] and pipe.get("stdout_bytes") == len(obj)
            and pipe.get("stderr_bytes") == 0 and pipe.get("stdin_written_bytes") == pipe.get("stdin_bytes")
            and all(pipe.get(k) is True for k in ("stdout_complete", "stderr_complete", "leader_reaped"))
            and receipt.get("binary_inventory") == {"defined": ["main"], "undefined": []}
            and receipt.get("output_sha256") == result.get("object_sha256") == pin(obj)["sha256"]
            and result.get("receipt_sha256") == pin(receipt_raw)["sha256"], "original object/publication/capture differs")
    lowering = receipt.get("source_export", {}).get("context", {}).get("lowering", {})
    require(lowering.get("result") == lowered and lowering.get("capture") == positive_capture
            and lowering.get("original_structured_utf8", "").encode() == original,
            "public receipt is not connected to actual native lowering")
    custody = document("native-owner-builds/custody.json")
    require(custody.get("schema") == "hepta.hia.complete-nominal-fixture-custody.v1"
            and custody.get("status") == "COMPLETE_BYTE_READBACK"
            and custody.get("scope") == "MATCHING_SOURCE_COLD_BUILD"
            and custody.get("image_count") == 11 and custody.get("selected_owner_groups") == 5
            and custody.get("matching_source_cold_build") is True,
            "original eleven-image/five-owner custody record differs")
    build = document("primitive-pipeline/build.json")
    require(build.get("status") == "NATIVE_WORKSPACE_PIPELINE_BUILT"
            and build.get("source_manifest") == expected_sources
            and build.get("cold_report_sha256") == result.get("cold_report_sha256"),
            "original four-stage pipeline does not bind this cold/source")
    oracle = document("primitive-vm-oracle.json")
    arguments = [[0, 0], [1, 2], [0xffffffff, 1], [0xffffffff, 0xffffffff],
                 [0x80000000, 0x80000000], [0x40000000, 1], [17, 99], [123456789, 987654321]]
    require(type(oracle) is list and len(oracle) == result.get("primitive_vm_cases") == 8
            and [row.get("arguments") for row in oracle] == arguments
            and all(row.get("expected") == ((a + b) & 0xffffffff)
                    == row.get("actual_VM_report", {}).get("result")
                    for row, (a, b) in zip(oracle, arguments)), "separate primitive VM oracle differs")
    negative = raw("negative-original-structured.json")
    expected_negative = json.loads(original)
    expected_negative["functions"][0]["blocks"][0]["ops"][1]["attrs"]["field"] = "missing"
    require(json.loads(negative) == expected_negative, "negative was not the original unknown-field mutation")
    _, negative_out, negative_err = stream_join("negative-lowering", negative, 2)
    failure = json.loads(negative_out)
    require(failure == result.get("negative_native_error") and failure.get("error_code") == "E_HIA_TYPE"
            and "unknown nominal field" in failure.get("error", "")
            and failure.get("input_sha256") == pin(negative)["sha256"]
            and failure.get("hosted_lowering_calls") == 0 and failure.get("native_transport_calls", {}).get("functions", 0) > 0
            and failure.get("primitive_output_accepted") is False,
            "unknown-field refusal was not the original native semantic result")
    require(not (root / "native/hia-scalar-record-pipeline/refused-output").exists(),
            "refused negative published an output directory")
    return {"native_ids": [NATIVE_ID], "original_status": result["status"],
            "owner_images": 11, "selected_owner_groups": 5, "separate_VM_cases": 8,
            "positive_object": pin(obj), "negative_native_returncode": 2,
            "negative_original_stderr_bytes": len(negative_err),
            "complete_image_and_nested_report_bodies_read_by_this_small_reader": False,
            "generated_object_executed": False, "machine_refinement_proved": False}


def main():
    if not sys.flags.isolated or not sys.dont_write_bytecode or sys.version_info[:3] != (3, 14, 10):
        raise ValueError("exact isolated bytecode-free Python required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--mode", required=True, choices=("tools-before", "tools-after", "originals"))
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--method-sha256", required=True)
    args = parser.parse_args()
    began = time.monotonic()
    deadline = began + 30
    root = args.root
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise ValueError("canonical task root required")
    capture = root / "capture"
    evidence = capture / "evidence"
    result = {"schema": "hia.audit.same-source-native-readback.v1", "mode": args.mode,
              "status": "HOLD", "product_imports": False, "execution_by_this_reader": False}
    failure = None
    def left():
        if time.monotonic() >= deadline:
            raise TimeoutError("unchanged 30-second evidence-read bound exhausted")
    try:
        sp = capture / "control/supervisor.py"
        sr = sp.read_bytes()
        if pin(sr)["git_blob"] != SUPERVISOR_GIT:
            raise ValueError("fixed source reader differs")
        spec = importlib.util.spec_from_file_location("fixed_native_readback_reader", sp)
        sup = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sup)
        controls = [(sp, sr)]
        method = Path(__file__).resolve(strict=True)
        mr, _ = sup.read_stable(method, 1 << 20)
        if pin(mr)["sha256"] != args.method_sha256:
            raise ValueError("fixed readback method differs")
        controls.append((method, mr))
        pp = capture / "control/plan.json"
        pr, _ = sup.read_stable(pp, 1 << 20)
        if pin(pr)["sha256"] != args.plan_sha256:
            raise ValueError("fixed active plan differs")
        plan = json.loads(pr)
        if plan.get("schema") != "hia.audit.scalar-record-native1-plan.v1" or plan.get("enabled") is not True:
            raise ValueError("exact active Native plan required")
        controls.append((pp, pr))
        if args.mode.startswith("tools-"):
            value = {"python": observe_tool(Path(sys.executable)), "ld": observe_tool(Path("/usr/bin/ld")),
                     "cc": observe_tool(Path("/usr/bin/cc")), "python_version": sys.version,
                     "platform": platform.system(), "machine": platform.machine(),
                     "scope": "Complete executable observations; shared libraries, kernel and host remain trusted."}
            if value["platform"] != "Linux" or value["machine"].lower() not in ("x86_64", "amd64"):
                raise ValueError("original Linux x86-64 profile required")
            raw = wire(value)
            if args.mode == "tools-after":
                sup.read_pinned(evidence / "tools-before.json", pin(raw), 1 << 20)
            save(evidence / (args.mode + ".json"), raw)
            result["complete_tools"] = pin(raw)
        else:
            aliases, missing, errors = [], [], []
            for name, relative in {**ALIASES, **OPTIONAL_ALIASES}.items():
                left()
                path = root / "native" / relative
                try:
                    if path.resolve(strict=True) != path:
                        raise ValueError("original path is not canonical")
                    raw, _ = sup.read_stable(path, 4 << 20)
                    save(evidence / name, raw)
                    aliases.append({"name": name, "original_relative_path": relative, **pin(raw)})
                except FileNotFoundError:
                    missing.append({"name": name, "original_relative_path": relative, "required": name in ALIASES})
                except Exception as error:
                    errors.append({"name": name, "type": type(error).__name__, "message": str(error)})
            result.update(complete_raw_aliases=aliases, missing=missing, read_errors=errors,
                          complete_large_native_evidence="Retained without truncation in the original artifact; not emitted in this small log.")
            if any(item["required"] for item in missing) or errors:
                raise ValueError("complete required small originals unavailable")
            observed_maps = []
            for stage in ("before", "after-cold", "after-native1", "final"):
                left()
                raw, _ = sup.read_stable(evidence / ("source-" + stage + ".json"), 2 << 20)
                observed_maps.append(pin(raw))
            if len({row["sha256"] for row in observed_maps}) != 1:
                raise ValueError("complete source snapshots differ")
            sm = json.loads((evidence / "source-before.json").read_bytes())
            bypath = {row["path"]: row for row in sm["files"]}
            support_raw = sup.read_pinned(root / "source/docs/HIA_SELFHOST_CORE_SUPPORT.json",
                                          {key: bypath["docs/HIA_SELFHOST_CORE_SUPPORT.json"][key] for key in ("bytes", "sha256", "git_blob")}, 1 << 20)
            authority = json.loads(support_raw)["source_identity"]["files"]
            if (len(authority) != plan["source"]["authority_files"]
                    or any(bypath.get(path, {}).get("sha256") != digest for path, digest in authority.items())):
                raise ValueError("actual declared source authority differs")
            expected_sources = {**authority, "docs/HIA_SELFHOST_CORE_SUPPORT.json": pin(support_raw)["sha256"]}
            observations = {}
            for label, status, schema in (("cold", "COLD_SELFHOST_REPLAY_PASS", "hepta.hia.selfhost-cold-replay.v1"),):
                left()
                r = json.loads((evidence / (label + "-report.json")).read_bytes())
                terminal = json.loads((evidence / (label + ".terminal.json")).read_bytes())
                owner = r.get("process_owner", {})
                checks = r.get("checks")
                if (r.get("schema") != schema or r.get("status") != status
                        or type(checks) is not dict or not checks
                        or any(type(v) is not bool or not v for v in checks.values())
                        or r.get("source_manifest") != expected_sources
                        or r.get("qualification_wall_limit_seconds") != 180 or r.get("cleanup_wall_limit_seconds") != 3
                        or terminal.get("observed_exit_code") != 0 or terminal.get("command_attempts") != 1
                        or owner.get("status") != "OWNED_PROCESS_COMPLETED" or owner.get("returncode") != 0
                        or owner.get("timed_out") is not False or owner.get("exit_observed_before_deadline") is not True
                        or owner.get("cleanup", {}).get("complete") is not True
                        or owner.get("cleanup", {}).get("observed_echild") is not True):
                    raise ValueError("original " + label + " qualification was not complete success")
                phase = json.loads((evidence / (label + "-phase-index.json")).read_bytes())
                entries = phase.get("phases", [])
                if (phase.get("schema") != "hepta.hia.selfhost-phase-index.v1" or len(entries) != 38
                        or {(x.get("family"), x.get("compiler_label")) for x in entries}
                            != {(family, compiler) for family in FAMILIES for compiler in ("original", "modified")}
                        or phase.get("completed") != 38 or phase.get("exceptions") != 0
                        or any(x.get("state") != "completed" or x.get("report_status") != "PASS" for x in entries)):
                    raise ValueError("original " + label + " phase index is incomplete")
                observations[label] = {"original_status": status, "original_check_count": len(checks), "complete_phases": 38}
            observations["native1"] = native_observation(root, evidence, expected_sources, sup, left)
            result.update(original_report_observations=observations, same_source_maps=observed_maps,
                          full_native_artifact_semantic_review=False,
                          scope="Original cold terminal/owner/phase-index plus exact Native1 streams, input/object/capture and source joins. Full original reports and archives remain separate review authority.")
        for path, raw in controls:
            sup.read_pinned(path, pin(raw), 1 << 20)
        left()
        result["status"] = "READBACK_COMPLETE"
    except BaseException as error:
        failure = error
        result["failure"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        result["seconds"] = time.monotonic() - began
        if time.monotonic() >= deadline:
            result["status"] = "HOLD"
            result.setdefault("failure", {"type": "TimeoutError", "message": "evidence read expired"})
        save(evidence / (args.mode + ".readback.json"), wire(result))
    print(json.dumps({"mode": args.mode, "status": result["status"], "seconds": result["seconds"]}), flush=True)
    if failure is not None and not isinstance(failure, Exception):
        raise failure
    return 0 if result["status"] == "READBACK_COMPLETE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
