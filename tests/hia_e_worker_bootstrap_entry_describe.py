#!/usr/bin/env python3
"""Observe one fresh-state native Worker call from the native-bound component.

This is a private native entry diagnostic, not a real MCP or model trial.
The E parent and its original business namespace remain unqualified/unchanged.
"""
from __future__ import annotations
import argparse
from hashlib import sha256
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import traceback

PREPARER_SHA256 = "51166edccbec513783dbcbf3611761634edd2c4f2d72e4e70779810f5f635c1b"
PREPARED_SHA256 = "ca4a966d7c179c8d9b04277d44210ca36f6a160400c61285971ac38a4c5377a1"
ENTRY_SHA256 = "a7e53a7e8477019bec5af80cbe786fe2c4b7bcf6a27c92fe41ff6b58f3e1b708"
CAPSULE_SHA256 = "da2015534a0f50830684f48a4f6dadf8947dd671abb8d82ad176871c8d214826"
ORIGINAL_PROFILE = "d84d7a9877bda82ace5228e07dd58357723fb2519009bef647244de897ba55e6"
ORIGINAL_REQUEST = "4be42ea3ca3edd59ec237c45232f0f43e817547165d3baf26ff16f7dcaee34d6"
ORIGINAL_WIRE = "06ecbd44886c27ca5216ed2d40ac2734cde3434ae317df2874fbc2e8470d5669"

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("preparer", "prepared-report", "source", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args(argv)
    if not (sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError("Python -I -B required")
    os.umask(0o077)
    source, output = args.source.resolve(), args.output.resolve()
    helper_raw = args.preparer.read_bytes()
    if sha256(helper_raw).hexdigest() != PREPARER_SHA256:
        raise ValueError("native preparer source changed")
    spec = importlib.util.spec_from_file_location("native_entry_component", args.preparer)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    m = helper
    m.require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
              "non-root native Linux x86-64 required")
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    state = private / "worker-state"
    m.require(not state.exists() and not state.is_symlink(), "fresh state must be absent")
    report = {"schema": "hepta.runtime.e-worker-bootstrap-first-entry.v1", "status": "HOLD",
        "observer": m.pin(Path(__file__).read_bytes()), "preparer": m.pin(helper_raw),
        "claims": {"original_E_qualified": False, "same_package_qualified": False,
                   "production_activated": False, "mcp_business_calls": 0,
                   "model_requests": 0, "original_business_job_replayed": False},
        "worker_business_calls": 0, "commands": [],
        "state_root": str(state), "state_root_precreated": False,
        "original_worker_wall_limit_seconds": 120, "cleanup_limit_seconds": 3}
    started = time.monotonic()
    try:
        parent_raw, parent_pin = m.exact(args.prepared_report.resolve(), PREPARED_SHA256)
        parent = m.strict_json(parent_raw)
        m.require(parent["schema"] == "hepta.runtime.e-worker-bootstrap-entry-component.v1"
            and parent["status"] == "PASS" and parent["inputs_unchanged"] is True
            and parent["old_entry_reproduced"] is True and parent["old_capsule_reproduced"] is True
            and parent["native_negative_controls"] == 4 and len(parent["commands"]) == 188
            and len(parent["original_roles"]) == 168
            and all(c.get("stdin_descriptor", {}).get("seals") == 15 for c in parent["commands"]),
            "native preparation is incomplete")
        m.require(parent["claims"]["original_E_qualified"] is False
            and parent["claims"]["same_package_qualified"] is False
            and parent["claims"]["worker_business_calls"] == 0
            and parent["claims"]["mcp_business_calls"] == 0, "parent component scope differs")
        installation = Path(parent["candidate"]["installation"])
        m.require(not output.is_relative_to(installation)
                  and not output.is_relative_to(source), "output aliases authority")
        entry_path = installation / "hia-agent-worker"
        entry_raw, entry_pin = m.exact(entry_path, ENTRY_SHA256)
        capsule_raw, capsule_pin = m.exact(installation / "evaluate-full-worker-capsule.bin", CAPSULE_SHA256)
        _, parts = m.sections(entry_raw)
        identities = m.strict_json(parts[5])
        profile, profile_pin = m.exact(installation / "worker.json", identities["native_helpers_sha256"])
        m.require(profile == parts[1], "entry profile differs")
        release = installation / "store" / m.PACKAGE
        declared = parent["candidate"]["roles"]
        m.require(len(declared) == 364 and len({r["name"] for r in declared}) == 364
                  and sum(row["candidate_changed"] is True for row in declared) == 1,
                  "component role inventory differs")
        captured = {}
        for row in declared:
            raw, pin = m.exact(release / row["name"], row["sha256"])
            m.require(len(raw) == row["bytes"]
                      and stat.S_IMODE((release / row["name"]).lstat().st_mode) == row["mode"],
                      "component role bytes/mode differ")
            captured[str(release / row["name"])] = pin
        report["prepared_report"] = parent_pin
        report["candidate"] = {"entry": entry_pin, "capsule": capsule_pin, "profile": profile_pin,
                               "installation": str(installation), "role_count": len(captured)}
        m.require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source).decode().strip() == m.D6,
                  "catalog source donor is not D6")
        catalog_raw, catalog_pin = m.exact(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                                         identities["catalog_sha256"])
        catalog = m.strict_json(catalog_raw)
        tool = [t for t in catalog["tools"] if t["name"] == "hia_describe"]
        m.require(len(tool) == 1, "catalog does not contain one describe tool")
        import jsonschema
        m.require(importlib.metadata.version("jsonschema") == "4.26.0", "independent schema dependency differs")
        report["schema_auditor"] = {"jsonschema": "4.26.0", "catalog": catalog_pin}
        metadata, meta_row = m.run_owned(entry_raw, ["--installation-manifest"], b"",
            output / "installation-manifest", installed_path=entry_path, wall=15)
        report["commands"].append(meta_row)
        m.require(m.strict_json(metadata) == identities, "native entry metadata differs")
        m.require(not state.exists(), "metadata observation created Worker state")
        before, after = m.bound_words(parts[6])
        request = {"arguments": {"section": "manifest"},
                   "catalog_sha256": identities["catalog_sha256"],
                   "profile_sha256": ORIGINAL_PROFILE,
                   "schema": "hia-agent-worker-request-v1", "tool": "hia_describe"}
        request["request_sha256"] = sha256(m.encoded(request)).hexdigest()
        m.require(request["request_sha256"] == ORIGINAL_REQUEST, "independent semantic request hash differs")
        wire = m.encoded(request) + b"\n"
        m.require(sha256(wire).hexdigest() == ORIGINAL_WIRE, "frozen semantic request wire differs")
        report["request"] = {"wire": m.pin(wire), "request_sha256": request["request_sha256"],
            "same_content_digest_is_expected": True,
            "fresh_state_namespace": str(state), "no_original_job_key_is_used": True}
        arguments = [*m.words(parts[7]), "--state-root", str(state), *before,
                     str(installation / "worker.json"), *after]
        report["worker_business_calls"] = 1
        response_raw, row = m.run_owned(entry_raw, arguments, wire, output / "describe",
                                        installed_path=entry_path, wall=120)
        report["commands"].append(row)
        value = m.strict_json(response_raw)
        m.require(value.get("schema") == "hia-agent-worker-report-v1"
            and value.get("complete") is True and value.get("tool") == "hia_describe"
            and all(value.get(key) == request[key] for key in
                    ("request_sha256", "profile_sha256", "catalog_sha256"))
            and all(value.get(key) == val for key, val in identities.items()),
            "native Worker report binding differs")
        jsonschema.Draft202012Validator(tool[0]["outputSchema"]).validate(value["response"])
        m.require(value["response"].get("status") == "completed", "native describe was rejected")
        root = state.lstat()
        m.require(stat.S_ISDIR(root.st_mode) and stat.S_IMODE(root.st_mode) == 0o700
                  and root.st_uid == os.geteuid(), "Worker did not create an owned 0700 root")
        report["response"] = {"wire": m.pin(response_raw), "value": value}
        report["state_files"] = []
        for path in sorted(state.rglob("*")):
            info = path.lstat()
            m.require(not stat.S_ISLNK(info.st_mode), "Worker state contains a symbolic link")
            if stat.S_ISREG(info.st_mode):
                _, row = m.read(path)
                report["state_files"].append(row)
            else:
                m.require(stat.S_ISDIR(info.st_mode), "Worker state has a nonordinary node")
        m.require(report["state_files"], "successful Worker produced no durable state")
        for path, before_pin in captured.items():
            _, after_pin = m.read(path)
            m.require(before_pin == after_pin, "native role changed during first describe")
        for path, before_pin in ((entry_path, entry_pin),
                                (installation / "evaluate-full-worker-capsule.bin", capsule_pin),
                                (installation / "worker.json", profile_pin),
                                (args.prepared_report.resolve(), parent_pin)):
            _, after_pin = m.read(path)
            m.require(before_pin == after_pin, "prepared authority changed during first describe")
        report["candidate_unchanged"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc),
                           "traceback": traceback.format_exc()}
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        m.save(output / "REPORT.json", report)
        print(json.dumps({"status": report["status"], "report": str(output / "REPORT.json"),
            "error": report.get("error", {}).get("message"),
            "worker_business_calls": report["worker_business_calls"],
            "state_root_exists": state.exists()}), flush=True)
    return 0 if report["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
