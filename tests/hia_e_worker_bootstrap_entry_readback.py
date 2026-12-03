#!/usr/bin/env python3
"""Read the one completed native describe without executing a Worker again.

The original observer HOLD is preserved. This supplemental reader closes only
the completed native-entry component; it does not grant E, MCP or cold recovery.
"""
from __future__ import annotations
import argparse
import copy
from hashlib import sha256
import importlib.metadata
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import time
import traceback
import jsonschema

HELPER = "51166edccbec513783dbcbf3611761634edd2c4f2d72e4e70779810f5f635c1b"
PREPARED = "ca4a966d7c179c8d9b04277d44210ca36f6a160400c61285971ac38a4c5377a1"
OBSERVED = "50c03d98d126dafe459f3fb33a43a8e3e9c0ea75481e298baf1e7e69b571804c"
STDOUT = "bed3d1619057ca17c5b0a27bcdc7991950b6b6c538cc47ec132fffa71e79101e"
PROCESS = "d15b9f7a19ddcdd97d4c9934acf6cc87957b8180f5706aeb1b292cc6d56a0455"
OLD_OBSERVER = "ad52d44c251efeca9770d3429205c974cd250c3bac6501f42bead84b86f1437a"
WIRE = "06ecbd44886c27ca5216ed2d40ac2734cde3434ae317df2874fbc2e8470d5669"
ENTRY = "a7e53a7e8477019bec5af80cbe786fe2c4b7bcf6a27c92fe41ff6b58f3e1b708"
CAPSULE = "da2015534a0f50830684f48a4f6dadf8947dd671abb8d82ad176871c8d214826"
REQUEST = "4be42ea3ca3edd59ec237c45232f0f43e817547165d3baf26ff16f7dcaee34d6"

def require(value, message):
    if not value:
        raise ValueError(message)

def bounded(value, limit):
    return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= limit

def validate_result(m, value, process, request, identities, validator, response_bytes):
    require(type(value) is dict and value.get("schema") == "hia-agent-worker-report-v1"
            and value.get("tool") == "hia_describe" and value.get("complete") is True,
            "native Worker did not complete describe")
    require(all(value.get(key) == request[key] for key in
                ("request_sha256", "profile_sha256", "catalog_sha256"))
            and all(value.get(key) == pin for key, pin in identities.items()),
            "native report identity differs")
    validator.validate(value["response"])
    require(value["response"].get("status") == "completed",
            "describe result is not completed")
    require(value["response"]["result"]["catalog_sha256"] == identities["catalog_sha256"],
            "result catalog differs")
    require(process.get("status") == "exited" and type(process.get("returncode")) is int
            and process["returncode"] == 0 and process.get("automatic_retry") is False,
            "native process did not exit once with zero")
    require(process.get("wall_limit_seconds") == 120
            and process.get("cleanup_limit_seconds") == 3
            and bounded(process.get("work_seconds"), 120)
            and bounded(process.get("cleanup_seconds"), 3),
            "native process changed or exceeded its original budget")
    require(all(process.get(key) is True for key in
                ("cleanup_confirmed", "exact_child_echild", "streams_complete"))
            and process.get("signal") == "SIGKILL-before-reap",
            "native ownership or complete streams are unconfirmed")
    require(process.get("stdin_descriptor") ==
            {"bytes": 350, "offset": 0, "sealed": True, "seals": 15}
            and process.get("stdin") == {"bytes": 350, "sha256": WIRE},
            "native input capture differs")
    require(process.get("files") ==
            {"stdout": m.pin(response_bytes), "stderr": m.pin(b"")},
            "native output receipt differs from the full retained bytes")
    return value["response"]["result"]["manifest"]

def controls(m, value, process, request, identities, validator, response_bytes):
    validate_result(m, value, process, request, identities, validator, response_bytes)
    cases = []
    mutations = [
        ("status-ok", ("response", "status"), "ok"),
        ("status-accepted", ("response", "status"), "accepted"),
        ("status-error", ("response", "status"), "error"),
        ("incomplete", ("complete",), False),
        ("different-tool", ("tool",), "hia_read"),
        ("different-request", ("request_sha256",), "0" * 64),
        ("different-profile", ("profile_sha256",), "0" * 64),
        ("different-helper", ("native_helpers_sha256",), "0" * 64),
        ("different-result-catalog", ("response", "result", "catalog_sha256"), "0" * 64),
    ]
    for name, path, replacement in mutations:
        changed, receipt = copy.deepcopy(value), copy.deepcopy(process)
        node = changed
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = replacement
        raw = m.encoded(changed) + b"\n"
        receipt["files"]["stdout"] = m.pin(raw)
        try:
            validate_result(m, changed, receipt, request, identities, validator, raw)
        except (ValueError, jsonschema.ValidationError):
            cases.append(name)
        else:
            raise ValueError("unsafe response accepted: " + name)
    for field, replacement in (
        ("returncode", 4), ("returncode", True), ("automatic_retry", True),
        ("wall_limit_seconds", 121), ("work_seconds", 120.001),
        ("cleanup_limit_seconds", 4), ("cleanup_seconds", 3.001),
        ("cleanup_confirmed", False), ("exact_child_echild", False),
        ("streams_complete", False), ("signal", "reap-before-kill"),
        ("stdin_descriptor", {"bytes": 350, "offset": 0, "sealed": True, "seals": 7}),
        ("stdin_descriptor", {"bytes": 350, "offset": 1, "sealed": True, "seals": 15}),
    ):
        receipt = copy.deepcopy(process)
        receipt[field] = replacement
        try:
            validate_result(m, value, receipt, request, identities, validator, response_bytes)
        except ValueError:
            cases.append("process-" + field + "-" + str(replacement))
        else:
            raise ValueError("unsafe process receipt accepted: " + field)
    return {"positive_original_completed": True, "refusals": cases, "refusal_count": len(cases)}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("preparer", "prepared-report", "observation", "source", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "Python -I -B is required")
    require(sys.version_info[:3] == (3, 12, 14)
            and importlib.metadata.version("jsonschema") == "4.26.0",
            "independent schema auditor identity differs")
    raw = args.preparer.read_bytes()
    require(sha256(raw).hexdigest() == HELPER, "preparer source differs")
    spec = importlib.util.spec_from_file_location("entry_readonly_helper", args.preparer)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    def no_execution(*unused, **other):
        raise ValueError("supplemental reader must never execute a native business child")
    m.run_owned = no_execution
    os.umask(0o077)
    observed_root, output = args.observation.resolve(), args.output.resolve()
    require(not output.is_relative_to(observed_root), "output aliases original observation")
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.e-worker-bootstrap-completed-readback.v1",
              "status": "HOLD", "original_observer_status": "HOLD",
              "new_worker_calls": 0, "mcp_calls": 0, "model_requests": 0,
              "original_E_qualified": False, "same_package_qualified": False,
              "cold_recovery_qualified": False, "observer": m.pin(Path(__file__).read_bytes())}
    start = time.monotonic()
    captured = {}
    def capture(path, expected=None):
        data, row = m.exact(path, expected) if expected else m.read(path)
        captured[str(path)] = row
        return data, row
    try:
        prepared_raw, prepared_pin = capture(args.prepared_report.resolve(), PREPARED)
        prepared = m.strict_json(prepared_raw)
        require(prepared["status"] == "PASS" and prepared["inputs_unchanged"] is True
                and len(prepared["commands"]) == 188, "native preparation differs")
        original_raw, original_pin = capture(observed_root / "REPORT.json", OBSERVED)
        original = m.strict_json(original_raw)
        require(original["status"] == "HOLD" and original["worker_business_calls"] == 1
                and original["observer"]["sha256"] == OLD_OBSERVER
                and original["state_root_precreated"] is False
                and original["error"]["message"] == "native describe was rejected"
                and len(original["commands"]) == 2, "original observer scope differs")
        installation = Path(prepared["candidate"]["installation"])
        require(not output.is_relative_to(installation), "output aliases installation")
        entry_raw, entry_pin = capture(installation / "hia-agent-worker", ENTRY)
        capsule_raw, capsule_pin = capture(installation / "evaluate-full-worker-capsule.bin", CAPSULE)
        _, parts = m.sections(entry_raw)
        identities = m.strict_json(parts[5])
        profile_raw, profile_pin = capture(installation / "worker.json", identities["native_helpers_sha256"])
        require(profile_raw == parts[1], "profile and native entry differ")
        for key, row in (("entry", entry_pin), ("capsule", capsule_pin), ("profile", profile_pin)):
            require(row == original["candidate"][key], "original entry authority changed: " + key)
        response_raw, response_pin = capture(observed_root / "describe/stdout.raw", STDOUT)
        stderr_raw, _ = capture(observed_root / "describe/stderr.raw", sha256(b"").hexdigest())
        process_raw, process_pin = capture(observed_root / "describe/process.json", PROCESS)
        process = m.strict_json(process_raw)
        require(process == original["commands"][1], "original process report differs")
        request_raw, request_pin = capture(observed_root / "describe/stdin.raw", WIRE)
        request = m.strict_json(request_raw)
        canonical = dict(request)
        canonical.pop("request_sha256")
        require(request["request_sha256"] == REQUEST == sha256(m.encoded(canonical)).hexdigest(),
                "original semantic request identity differs")
        before, after = m.bound_words(parts[6])
        expected_argv = [str(installation / "hia-agent-worker"), *m.words(parts[7]),
                         "--state-root", original["state_root"], *before,
                         str(installation / "worker.json"), *after]
        require(process["argv"] == expected_argv and process["arguments"] == expected_argv[1:]
                and process["executable"] == m.pin(entry_raw)
                and process["installed_path"] == str(installation / "hia-agent-worker"),
                "original native execution authority differs")
        metadata_raw, _ = capture(observed_root / "installation-manifest/stdout.raw")
        require(m.strict_json(metadata_raw) == identities
                and original["commands"][0]["files"]["stdout"] == m.pin(metadata_raw),
                "original installation metadata differs")
        catalog_raw, catalog_pin = capture(
            args.source.resolve() / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
            identities["catalog_sha256"])
        catalog = m.strict_json(catalog_raw)
        tools = [v for v in catalog["tools"] if v["name"] == "hia_describe"]
        require(len(tools) == 1, "describe catalog differs")
        validator = jsonschema.Draft202012Validator(tools[0]["outputSchema"])
        value = m.strict_json(response_raw)
        manifest_ref = validate_result(m, value, process, request, identities, validator, response_raw)
        report["controls"] = controls(m, value, process, request, identities, validator, response_raw)
        state = Path(original["state_root"])
        require(state == observed_root / "private/worker-state", "state namespace differs")
        root = state.lstat()
        require(stat.S_ISDIR(root.st_mode) and stat.S_IMODE(root.st_mode) == 0o700
                and root.st_uid == os.geteuid(), "created state root is unsafe")
        state_rows = []
        for path in sorted(state.rglob("*")):
            info = path.lstat()
            require(info.st_uid == os.geteuid() and not stat.S_ISLNK(info.st_mode),
                    "state owner or link differs")
            if stat.S_ISREG(info.st_mode):
                _, row = capture(path)
                state_rows.append(row)
            else:
                require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700,
                        "state contains an unsafe directory or nonordinary node")
        require(state_rows, "no persistent state")
        manifest_raw, manifest_pin = capture(state / "artifacts" / manifest_ref["sha256"],
                                            manifest_ref["sha256"])
        manifest = m.strict_json(manifest_raw)
        require(manifest["schema"] == "hepta.hia.agent.manifest.v1"
                and manifest["installation"] == identities
                and manifest["catalog_sha256"] == identities["catalog_sha256"],
                "persisted manifest does not bind this installation")
        references = [*manifest["resources"].values(), *manifest["profile_manifests"].values()]
        require(len(references) == 26, "manifest reference inventory differs")
        for ref in references:
            require(re.fullmatch(r"[0-9a-f]{64}", ref["sha256"]) is not None,
                    "manifest artifact digest is malformed")
            capture(state / "artifacts" / ref["sha256"], ref["sha256"])
        for role, profile in manifest["profiles"].items():
            require(profile["sha256"] == manifest["profile_manifests"][role]["sha256"],
                    "persisted profile references differ")
        wal, wal_pin = capture(state / "store/wal.data")
        namespace, namespace_pin = capture(state / "store/namespace.bin")
        require(wal and len(namespace) == 16, "durable native Store files are incomplete")
        release = installation / "store" / m.PACKAGE
        declared = prepared["candidate"]["roles"]
        require(len(declared) == 364
                and {p.name for p in release.iterdir()} == {r["name"] for r in declared},
                "native role inventory differs")
        roles = []
        for row in declared:
            raw, now = capture(release / row["name"], row["sha256"])
            require(len(raw) == row["bytes"]
                    and stat.S_IMODE((release / row["name"]).lstat().st_mode) == row["mode"],
                    "native role bytes/mode differ from preparation")
            roles.append(now)
        m.save(output / "state-files.json", state_rows)
        m.save(output / "role-files.json", roles)
        for path, pinned in captured.items():
            _, now = m.read(path)
            require(now == pinned, "input changed during supplemental readback: " + path)
        report.update(
            status="PASS", scope="SUPPLEMENTAL_NATIVE_ENTRY_COMPLETED_PARENT_HOLD",
            prepared=prepared_pin, original_observer=original_pin,
            original_native_process=process_pin, original_response=response_pin,
            original_request=request_pin, catalog=catalog_pin, response=value,
            state={"root":str(state), "mode":0o700, "owner":root.st_uid,
                   "ordinary_files":len(state_rows), "manifest":manifest_pin,
                   "referenced_artifacts":len(references), "wal":wal_pin, "namespace":namespace_pin,
                   "inventory":m.pin((output / "state-files.json").read_bytes())},
            current_roles_equal_preparation={"count":len(roles),
                "inventory":m.pin((output / "role-files.json").read_bytes())},
            all_captured_inputs_unchanged_during_readback=True,
            original_native_work_seconds=process["work_seconds"],
            original_native_cleanup_seconds=process["cleanup_seconds"],
            original_worker_business_calls=1)
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc),
                           "traceback": traceback.format_exc()}
    finally:
        report["elapsed_seconds"] = time.monotonic() - start
        m.save(output / "REPORT.json", report)
        print(json.dumps({"status":report["status"], "report":str(output / "REPORT.json"),
                          "error":report.get("error",{}).get("message"),
                          "new_worker_calls":0}), flush=True)
    return 0 if report["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
