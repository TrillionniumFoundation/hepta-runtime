#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain original ARM producer captures after their unchanged process owners.

The bounded failure diagnostics remain a separate observation. This archive
preserves complete successful captures and terminal records for independent
review. It never dispatches, replays, observes, signals or qualifies a process.
Only fixed public fixture paths and exact terminal-indexed owner records are
read. Supervisor environments, Runtime configs and private SSH files stay out.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
from pathlib import Path
import re
import stat
import sys

HELPER = Path(__file__).with_name("hia_arm64_github_qualification.py")
SPEC = importlib.util.spec_from_file_location("arm_capture_custody", HELPER)
route = importlib.util.module_from_spec(SPEC)
exec(compile(HELPER.read_bytes(), str(HELPER), "exec"), route.__dict__)

CAPTURE_BYTES = 128 << 20
TOTAL_BYTES = 512 << 20
MAX_WORKERS_PER_TARGET = 512
PREPARATION = "hosted-arm64-native-json-core-owners/preparation.json"
ROLES = ("lowering", "container", "core_admission", "json_decode", "json_canonical", "packet")
REQUEST_FIELDS = frozenset({"schema", "runtime", "runtime_source", "hepta", "sources",
    "runtime_binary_sha256", "qualification_sources", "output", "private", "bundle",
    "config_path", "config_sha256", "source_manifest_sha256", "preparation_path",
    "preparation_sha256", "selection", "installation", "cold_report", "cold_report_sha256"})
OWNER_FIELDS = frozenset({"execution_mode", "system_jobctl", "id", "host", "ssh_target",
    "unit", "remote_job_dir", "executable", "args", "cwd", "env_keys", "created_unix_ms",
    "idempotency_key", "request_fingerprint", "request_digest", "launch_state", "launch_error"})
FIXED = ("report.json", "original-cold-report.json", PREPARATION) + tuple(
    name for label in ("macos", "android") for name in (
        "requests/" + label + ".json",
        *("targets/" + label + "/" + leaf for leaf in (
            "capture.json", "owned-return.json", "owner-receipt.json", "producer.stdout.json",
            "producer-summary.json", "original-owner-inventory/terminals.json")),
        *("targets/" + label + "/lane-%d/" % lane + leaf
          for lane in range(3) for leaf in ("capture.json", "calls.jsonl")),
        *("targets/" + label + "/original-owner-inventory/terminal-lane-%d.jsonl" % lane
          for lane in range(3))))


def require(condition, message):
    route.require(condition, message)


def expected_owner_arguments(request, preparation):
    flags = {"--state-root": str(Path(request["private"]) / "worker-state"),
        "--artifact-root": str(Path(request["output"]).parents[1] / "inputs"),
        "--hosted-scalar-object-profile": request["selection"]["profile"],
        "--hosted-scalar-object-owner-profile": "hepta.hia.program.arm64-scalar-hia-lowering-object.v3"}
    flags.update({"--expected-" + key.replace("_", "-"): value
                  for key, value in request["installation"].items()})
    for role in ROLES:
        identity = preparation[role + "_identity"]
        prefix = "--hosted-scalar-object-" + role.replace("_", "-") + "-manifest"
        flags[prefix] = identity["manifest_path"]
        flags[prefix + "-sha256"] = identity["manifest_sha256"]
    return flags


def admit_owner(raw, terminal, request, preparation):
    """Reject arbitrary job commands and environment-bearing records before copying."""
    owner = route.document(raw)
    require(type(owner) is dict and set(owner) == OWNER_FIELDS, "closed original HIA owner schema")
    ident = terminal["owner_id"]
    args = owner["args"]
    require(type(args) is list and args[:5] == ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker"]
            and args[-1:] == ["--request-json-stdin"] and (len(args) - 6) % 2 == 0,
            "original HIA Worker argv required")
    flags = dict(zip(args[5:-1:2], args[6:-1:2]))
    require(len(flags) == (len(args) - 6) // 2 and flags == expected_owner_arguments(request, preparation),
            "original HIA Worker flags differ from retained preparation")
    require(owner["id"] == ident and owner["host"] == "loopback"
            and owner["execution_mode"] == "operator" and owner["system_jobctl"] is False
            and owner["unit"] == "hepta-runtime-job-" + ident
            and owner["remote_job_dir"] == str(Path(request["private"]) / "owner-state/jobs" / ident)
            and owner["executable"] == sys.executable and owner["cwd"] == request["hepta"]
            and owner["env_keys"] == ["HIA_TRANSPORT_ARGUMENTS_SHA256", "LC_ALL"]
            and owner["launch_state"] == "launched" and owner["launch_error"] is None
            and type(owner["ssh_target"]) is str
            and re.fullmatch(r"ssh://[A-Za-z0-9_.-]{1,64}@127\.0\.0\.1:[0-9]{1,5}", owner["ssh_target"])
            and type(owner["idempotency_key"]) is str
            and re.fullmatch(r"hia-agent-[0-9a-f]{64}", owner["idempotency_key"])
            and type(owner["request_digest"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", owner["request_digest"])
            and type(owner["created_unix_ms"]) is int and 0 <= owner["created_unix_ms"] < 1 << 128
            and type(owner["request_fingerprint"]) is int and 0 <= owner["request_fingerprint"] < 1 << 64,
            "original disposable HIA owner identity or environment keys differ")
    require(route.digest(raw) == terminal["owner_sha256"], "original terminal owner digest differs")


def retain(export_output, output, identity, pair):
    require(pair.get("schema") == "hepta.runtime.arm64-github-source-pair.v1"
            and all(pair.get("sources", {}).get(name, {}).get("commit") == identity[name + "_commit"]
                    for name in ("runtime", "hepta")), "original run/source pair required")
    for path in (export_output, output):
        require(path.is_absolute() and path.resolve(strict=False) == path, "canonical custody path required")
    require(not output.exists() and not output.is_relative_to(export_output)
            and not export_output.is_relative_to(output), "new disjoint custody destination required")
    parent = output.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid()
            and not parent.st_mode & 0o022, "owned custody publication parent required")
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.arm64-producer-original-captures.v1",
        "status": "INCOMPLETE", "run": identity, "source_pair_before": pair,
        "limits": {"capture_file_bytes": CAPTURE_BYTES, "archive_bytes": TOTAL_BYTES,
                   "indexed_workers_per_target": MAX_WORKERS_PER_TARGET},
        "files": {}, "targets": {}, "retained_bytes": 0,
        "producer_qualification_accepted": False, "target_execution_qualified": False,
        "processes_started_observed_or_signalled": False,
        "private_configs_or_supervisor_environments_read": False,
        "original_qualification_or_cleanup_limits_changed": False}

    def keep(name, validator=None):
        try:
            limit = CAPTURE_BYTES if name.endswith(("/capture.json", "/calls.jsonl")) else route.MAX_FILE
            raw = route.ordinary(export_output / name, limit=min(limit, TOTAL_BYTES - report["retained_bytes"]),
                                 empty=name.endswith(".jsonl"))
            if validator is not None:
                validator(raw)
            route.create(output / name, raw)
            report["retained_bytes"] += len(raw)
            report["files"][name] = {"state": "retained", "bytes": len(raw), "sha256": route.digest(raw)}
            return raw
        except FileNotFoundError:
            report["files"][name] = {"state": "missing"}
        except (OSError, RuntimeError, ValueError, TypeError, KeyError, RecursionError) as error:
            report["files"][name] = {"state": "unavailable", "error_type": type(error).__name__}
        return None

    for name in FIXED:
        # Public producer requests contain paths and digests, never an env map.
        def public_request(raw):
            value = route.document(raw)
            require(type(value) is dict and set(value) == REQUEST_FIELDS, "closed public producer request")
        keep(name, public_request if name.startswith("requests/") else None)

    def retained_json(name):
        require(report["files"].get(name, {}).get("state") == "retained", "original bytes unavailable")
        return route.document(route.ordinary(output / name, limit=CAPTURE_BYTES))

    for label, target in zip(("macos", "android"), route.TARGETS):
        prefix = "targets/" + label + "/"
        state = {"state": "unavailable", "original_workers_retained": 0}
        report["targets"][label] = state
        try:
            request = retained_json("requests/" + label + ".json")
            capture = retained_json(prefix + "capture.json")
            summary = retained_json(prefix + "producer-summary.json")
            stdout = retained_json(prefix + "producer.stdout.json")
            preparation = retained_json(PREPARATION)
            require(request["schema"] == "hepta.runtime.arm64-six-owner-producer-request.v1"
                    and request["sources"] == {name: {key: pair["sources"][name][key] for key in ("commit", "tree")}
                                               for name in ("hepta", "runtime")}
                    and request["output"] == str(export_output / prefix)
                    and request["private"] == str(export_output.with_name(export_output.name + ".private") / label)
                    and set(request["installation"]) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                    and request["preparation_path"] == str(export_output / PREPARATION)
                    and request["preparation_sha256"] == report["files"][PREPARATION]["sha256"]
                    and request["selection"]["label"] == label and request["selection"]["target"] == target,
                    "original public request/source/preparation binding differs")
            require(capture["schema"] == "hepta.runtime.arm64-six-owner-producer-capture.v1"
                    and capture["status"] == "CAPTURED" and capture["target"] == target
                    and capture["lanes"] == 3 and capture["objects"] == 11 and capture["cases"] == 868
                    and capture["request_sha256"] == report["files"]["requests/" + label + ".json"]["sha256"]
                    and capture["sources"] == request["sources"]
                    and stdout["report_sha256"] == summary["original_capture_sha256"]
                        == report["files"][prefix + "capture.json"]["sha256"],
                    "original terminal does not bind the complete target capture")
            inventory = prefix + "original-owner-inventory/"
            terminals = retained_json(inventory + "terminals.json")
            require(type(terminals) is list and 1 <= len(terminals) <= MAX_WORKERS_PER_TARGET
                    and capture["original_owner_inventory"]["workers"] == len(terminals)
                    and capture["original_owner_inventory"]["original_terminals_sha256"]
                        == report["files"][inventory + "terminals.json"]["sha256"],
                    "original complete terminal index differs")
            seen = set()
            for terminal in terminals:
                ident = terminal["owner_id"]
                require(type(ident) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", ident)
                        and ident not in seen and type(terminal["controller_lane"]) is int
                        and 0 <= terminal["controller_lane"] < 3, "unique closed original owner identity required")
                seen.add(ident)
                raw = keep(inventory + ident + ".json",
                           lambda raw: admit_owner(raw, terminal, request, preparation))
                state["original_workers_retained"] += raw is not None
            require(state["original_workers_retained"] == len(terminals), "an original indexed owner was not retained")
            for lane in range(3):
                lane_capture = retained_json(prefix + "lane-%d/capture.json" % lane)
                require(lane_capture["status"] == "CAPTURED" and lane_capture["target"] == target
                        and lane_capture["lane"] == lane and lane_capture["transport"]["returncode"] == 0,
                        "original complete lane capture required")
            state.update(state="originals_retained", indexed_workers=len(terminals),
                         independent_terminal_review_required=True)
        except (OSError, RuntimeError, ValueError, TypeError, KeyError, RecursionError) as error:
            state["error_type"] = type(error).__name__
    report["retained_files"] = sum(row["state"] == "retained" for row in report["files"].values())
    if (all(row["state"] == "retained" for row in report["files"].values())
            and all(row["state"] == "originals_retained" for row in report["targets"].values())):
        report["status"] = "ORIGINALS_RETAINED"
    route.create(output / "retention.json", route.wire(report))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source-before", "export-output", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, "Python -I -B required")
    os.umask(0o077)
    report = retain(args.export_output, args.output, route.run_identity(os.environ),
                    route.document(route.ordinary(args.source_before)))
    print(route.wire({key: report[key] for key in ("status", "retained_files", "retained_bytes")}).decode(), end="")
    return 1 if args.require_complete and report["status"] != "ORIGINALS_RETAINED" else 0


if __name__ == "__main__":
    raise SystemExit(main())
