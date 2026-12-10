#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify only Describe entry identity and replay through an isolated MCP owner.

This independent scope never calls Artifact, Context, candidate, proof, emit or
evaluate. It does not replace the full native-worker lifecycle qualification.
Catalog-bound domain controls remain unexecuted. The original full qualifier,
its deadlines, and all historical HOLD reports remain unchanged.
"""
from __future__ import annotations

import argparse
import copy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import traceback


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "runtime-source", "hepta", "installation", "worker-manifest", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-source", "runtime-sha256", "hepta-source", "helper-sha256",
                 "entry-sha256", "worker-sha256", "backend-sha256"):
        parser.add_argument("--expected-" + name, required=True)
    parser.add_argument("--allow-local-mcp", action="store_true")
    parser.add_argument("--allow-disposable-sshd", action="store_true")
    args = parser.parse_args(argv)
    if sys.flags.isolated != 1 or not sys.dont_write_bytecode:
        parser.error("run this independent qualification with Python -I -B")
    if not args.allow_local_mcp or not args.allow_disposable_sshd:
        parser.error("explicit local MCP and disposable SSH authorization is required")
    source = args.runtime_source.resolve(strict=True)
    if (source / "tests/hia_native_worker_entry_controls.py").resolve() != Path(__file__).resolve():
        parser.error("controller must belong to the selected Runtime source")
    shared = load_module("hia_entry_shared", source / "tests/hia_native_worker_route_external.py")
    controls = load_module("hia_entry_owner_controls", source / "tests/hia_native_helper_mcp_integration.py")
    require, pin, encoded, write_json = shared.require, shared.pin, shared.encoded, shared.write_json
    output = args.output.absolute()
    require(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(output)) is not None
            and not output.exists() and output == output.resolve(),
            "qualification requires a fresh, unaliased output directory")
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    runtime, hepta = args.runtime.resolve(strict=True), args.hepta.resolve(strict=True)
    installation = args.installation.absolute()
    require(installation == installation.resolve(strict=True)
            and not output.is_relative_to(installation), "state must remain outside the installation")
    entry = installation / "hia-agent-worker"
    helpers = args.worker_manifest.absolute()
    require(helpers.is_relative_to(installation), "helper manifest must belong to the selected installation")
    report = {"schema": "hepta.runtime.native-worker-describe-entry-controls.v1", "status": "HOLD",
              "checks": {}, "sessions": [], "domain_calls": [], "wrong_pin_cases": [],
              "scope": {"qualification": "independent_describe_entry_controls",
                        "whole_native_lifecycle_qualified": False, "production_deployed": False,
                        "github_hosted_helper_gate": False, "whole_stack_rewritten_in_hia": False,
                        "prior_full_lifecycle_hold_replaced": False},
              "not_executed": {
                  "catalog_changed_domain_request": "Describe has no catalog_sha256 argument; this control requires a different domain tool",
                  "artifact_context_candidate_proof_emit_evaluate": "Outside this Describe-only scope",
                  "fresh_model_learning_and_net_optimization_benefit": "Outside this entry scope"}}
    started = time.monotonic()
    journal = (output / "calls.jsonl").open("xb")
    transport = ssh = None
    active_config = None
    cleanup_errors = []

    def save():
        report["elapsed_seconds"] = round(time.monotonic() - started, 6)
        write_json(output / "report.json", report)

    def close_transport():
        nonlocal transport
        if transport is not None:
            report["sessions"].append({"initialize": transport.initialized,
                                       "protocol": transport.protocol_records,
                                       "stderr": transport.stderr()})
            transport.close()
            transport = None

    def open_transport(config_path):
        nonlocal active_config
        from tools.hia_agent_native_transport import MCPStdio
        active_config = config_path
        return MCPStdio([str(runtime), "mcp", "--path", str(output),
                         "--runtime-config", str(config_path)], cwd=source,
                        env=ssh.env, timeout=180)

    def describe(label):
        # This is the entire allowed HIA tool surface of this qualification.
        arguments = {"section": "manifest"}
        response = transport.call("hia_describe", arguments)
        report["domain_calls"].append({"label": label, "tool": "hia_describe",
                                       "arguments": arguments, "response": copy.deepcopy(response)})
        save()
        return response

    def interrupted(signum, _frame):
        raise KeyboardInterrupt("original entry qualifier interrupted by signal " + str(signum))

    old_term = signal.signal(signal.SIGTERM, interrupted)
    try:
        save()
        report["inputs"] = {"runtime": pin(runtime, args.expected_runtime_sha256),
                            "entry": pin(entry, args.expected_entry_sha256),
                            "helpers": pin(helpers, args.expected_helper_sha256),
                            "full_qualifier": pin(source / "tests/hia_native_worker_route_external.py")}
        require(entry.read_bytes()[:4] == b"\x7fELF", "native entry must be an ELF image")
        report["sources"] = {"runtime": controls.source_identity(source, args.expected_runtime_source),
                             "hepta": controls.source_identity(hepta, args.expected_hepta_source)}
        report["python_source_imports"] = controls.prepare_source_imports([hepta, source], private / "import-cache")
        sys.path.insert(0, str(hepta))
        sys.path.insert(0, str(source / "deploy"))
        from hia_mcp_catalog import verify_native
        native_catalog = source / "src/mcp/hia_native_worker_catalog.json"
        require(pin(native_catalog)["sha256"] == shared.NATIVE_CATALOG_SHA256
                == pin(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")["sha256"],
                "Runtime and native worker must share the exact b15 catalog")
        env = controls.clean_environment()
        identity_argv = [str(entry), "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                         "--native-helpers-manifest", str(helpers),
                         "--expected-native-helpers-sha256", args.expected_helper_sha256,
                         "--installation-manifest"]
        observed = subprocess.run(identity_argv, cwd=installation, env=env, timeout=30,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (output / "installation.stdout.json").write_bytes(observed.stdout)
        (output / "installation.stderr.log").write_bytes(observed.stderr)
        require(observed.returncode == 0 and not observed.stderr, "native installation identity was refused")
        expected_pins = {"worker_sha256": args.expected_worker_sha256,
                         "backend_sha256": args.expected_backend_sha256,
                         "catalog_sha256": shared.NATIVE_CATALOG_SHA256,
                         "native_helpers_sha256": args.expected_helper_sha256}
        report["installation"] = json.loads(observed.stdout)
        require(all(report["installation"].get(k) == v for k, v in expected_pins.items()),
                "native installation identity differs from mandatory caller pins")
        ssh = shared.PrivateLoopbackSSH(private, output, env)
        ssh.start()
        report["private_ssh"] = ssh.identities
        config = {"state_dir": str(private / "controller-state"),
                  "controller_workspace_roots": [str(output)],
                  "hosts": {"loopback": {"execution_mode": "operator", "ssh_target": ssh.target,
                      "platform": "linux", "remote_state_dir": str(private / "owner-state"),
                      "allow_execute": True, "allow_write": True, "allow_job_network": True,
                      "allow_detached_fallback": False,
                      "allowed_read_path_prefixes": [str(installation), str(runtime.parent), str(output), "/usr/bin"],
                      "allowed_write_path_prefixes": [str(output)]}},
                  "hia_worker": {"host": "loopback", "mode": "native_worker",
                      "native_worker": {"launcher_executable": str(runtime),
                          "launcher_sha256": args.expected_runtime_sha256,
                          "image_path": str(entry), "image_sha256": args.expected_entry_sha256},
                      "working_directory": str(installation), "state_root": str(private / "worker-state"),
                      "artifact_roots": [], **expected_pins, "native_helpers_manifest": str(helpers),
                      "timeout_seconds": 120, "memory_max_bytes": 1073741824}}
        config_path = output / "runtime-config.json"
        write_json(config_path, config)
        transport = open_transport(config_path)
        report["tools_list"] = transport.list_tools()
        verify_native(report["tools_list"], "native-worker")
        report["checks"]["actual_native_catalog"] = True
        before = controls.job_ids(transport, journal)
        original = describe("correct_pins")
        require(original.get("status") == "completed", "correct-pin Describe did not complete")
        after = controls.job_ids(transport, journal)
        added = sorted(set(after) - set(before))
        require(len(added) == 1 and set(before) <= set(after),
                "Describe must retain exactly one new original durable owner")
        records = [json.loads(path.read_bytes())
                   for path in (private / "controller-state" / "jobs").glob("*.json")]
        matching = [row for row in records if row.get("id") == added[0]]
        require(len(matching) == 1, "Describe must retain its unique original owner record")
        owner = matching[0]
        require(owner["id"] == added[0] and owner["executable"] == str(runtime)
                and owner["args"][0] == "hia-native-worker", "durable owner lost the selected native launcher")
        arguments = {"section": "manifest"}
        profile_sha = sha256(encoded(config["hia_worker"])).hexdigest()
        request_sha = sha256(encoded({"schema": "hia-agent-worker-request-v1", "tool": "hia_describe",
            "arguments": arguments, "profile_sha256": profile_sha,
            "catalog_sha256": shared.NATIVE_CATALOG_SHA256})).hexdigest()
        owner_key = "hia-agent-" + sha256(encoded({"tool": "hia_describe",
            "readonly_request_sha256": request_sha})).hexdigest()
        require(owner["idempotency_key"] == owner_key, "Describe owner key lost its original typed request")
        owner_ref = {"host": "loopback", "job_id": owner["id"]}
        retained = controls.generic_call(transport, "process_read", {**owner_ref, "limit": 16384}, journal)
        require(retained.get("job_id") == owner["id"] and retained.get("stdout", {}).get("offset") == 0
                and retained["stdout"].get("eof") is True, "original worker report was not retained completely")
        retained_report = json.loads(bytes.fromhex(retained["stdout"]["bytes_hex"]))
        require(retained_report.get("schema") == "hia-agent-worker-report-v1"
                and retained_report.get("complete") is True
                and retained_report.get("profile_sha256") == profile_sha
                and retained_report.get("request_sha256") == request_sha
                and retained_report.get("tool") == "hia_describe"
                and retained_report.get("response") == original
                and all(retained_report.get(k) == v for k, v in expected_pins.items()),
                "native report lost its original request, profile, or installation binding")
        owner_status = controls.generic_call(transport, "process_status", owner_ref, journal)
        require(owner_status.get("state") == "succeeded" and owner_status.get("exit_code") == 0
                and owner_status.get("terminal_publication_confirmed") is True,
                "original native worker lacks a confirmed successful terminal")
        report["original_operation"] = {"record": owner, "status": owner_status,
                                        "retained_worker_report": retained_report}
        report["checks"]["describe_native_argv_report_and_owner_bind_same_request"] = True
        close_transport()
        transport = open_transport(config_path)
        replayed = describe("correct_pins_restart_observation")
        require(replayed == original and controls.job_ids(transport, journal) == after,
                "same Describe request after restart changed result or allocated another job")
        report["checks"]["describe_restart_same_result_and_no_new_job"] = True
        for selector in ("launcher", "image", "helpers"):
            wrong = copy.deepcopy(config)
            if selector == "helpers":
                wrong["hia_worker"]["native_helpers_sha256"] = "0" * 64
            else:
                wrong["hia_worker"]["native_worker"][selector + "_sha256"] = "0" * 64
            wrong_path = output / ("wrong-" + selector + ".json")
            write_json(wrong_path, wrong)
            close_transport()
            transport = open_transport(wrong_path)
            initial_ids = controls.job_ids(transport, journal)
            response = describe("wrong_" + selector)
            case = {"selector": selector, "initial_response": copy.deepcopy(response)}
            report["wrong_pin_cases"].append(case)
            save()
            if response.get("status") == "accepted":
                initial_operation = response["operation"]
                require(initial_operation["host"] == "loopback", "initial ACK changed host")
                close_transport()
                transport = open_transport(wrong_path)
                case["original_owner_wait"] = controls.generic_call(transport, "process_wait",
                    {"host": "loopback", "job_id": initial_operation["job_id"], "timeout_seconds": 30}, journal)
                save()
                response = describe("wrong_" + selector + "_original_observation")
                require(response.get("operation") == initial_operation,
                        "observing original ACK replaced its operation or request binding")
            require(response["status"] == "unknown" and response["error"]["retry_action"] == "observe_original",
                    "wrong native pin must retain an unknown original operation")
            operation = response["operation"]
            require(operation["host"] == "loopback", "wrong-pin operation changed host")
            ids = controls.job_ids(transport, journal)
            require(set(ids) - set(initial_ids) == {operation["job_id"]},
                    "wrong-pin request did not retain exactly one original owner")
            close_transport()
            transport = open_transport(wrong_path)
            replay = describe("wrong_" + selector + "_restart_observation")
            require(replay["status"] == "unknown" and replay["operation"] == operation
                    and controls.job_ids(transport, journal) == ids,
                    "wrong-pin restart observation lost original unknown operation")
            owner_ref = {"host": operation["host"], "job_id": operation["job_id"]}
            status = controls.generic_call(transport, "process_status", owner_ref, journal)
            require(status.get("state") == "failed" and status.get("exit_code") != 0
                    and status.get("terminal_publication_confirmed") is True,
                    "wrong-pin worker lacks a confirmed original terminal refusal")
            captured = controls.retain_failed_worker_output(transport, operation["job_id"], output, journal)
            case.update(response=response, replayed=replay, owner_status=status, output=captured)
            save()
        report["checks"]["wrong_native_pins_refuse_and_preserve_original_owner"] = True
        report["sources_after"] = {"runtime": controls.source_identity(source, args.expected_runtime_source),
                                   "hepta": controls.source_identity(hepta, args.expected_hepta_source)}
        require(report["sources_after"] == report["sources"], "selected source changed")
        require(pin(entry, args.expected_entry_sha256) == report["inputs"]["entry"]
                and pin(helpers, args.expected_helper_sha256) == report["inputs"]["helpers"]
                and pin(runtime, args.expected_runtime_sha256) == report["inputs"]["runtime"]
                and pin(source / "tests/hia_native_worker_route_external.py") == report["inputs"]["full_qualifier"],
                "selected inputs or original full qualifier changed")
        report["checks"]["fixed_source_and_installed_inputs_preserved"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        if ssh is not None and active_config is not None:
            if transport is None or transport.write_failed or transport.process.poll() is not None:
                try:
                    close_transport()
                    transport = open_transport(active_config)
                    report["cleanup_reconnected_to_original_controller"] = True
                except Exception as exc:
                    cleanup_errors.append("original controller reconnect: " + str(exc))
        if transport is not None:
            try:
                original_ids = controls.job_ids(transport, journal)
                report["original_job_ids"] = original_ids
                for job_id in original_ids:
                    operation = {"host": "loopback", "job_id": job_id}
                    state = controls.generic_call(transport, "process_status", operation, journal)
                    if state.get("terminal_publication_confirmed") is not True:
                        if report["status"] == "PASS":
                            report["status"] = "HOLD"
                            cleanup_errors.append("qualified original operation remained nonterminal: " + job_id)
                        controls.generic_call(transport, "process_cancel", operation, journal)
                        observed = controls.generic_call(transport, "process_wait", {**operation, "timeout_seconds": 30}, journal)
                        require(observed.get("terminal_publication_confirmed") is True,
                                "original operation termination is unconfirmed: " + job_id)
            except Exception as exc:
                cleanup_errors.append("original owner reconciliation: " + str(exc))
        try:
            close_transport()
        except Exception as exc:
            cleanup_errors.append("MCP transport: " + str(exc))
        listener_errors = []
        if ssh is not None:
            listener_errors = ssh.close()
            cleanup_errors.extend(listener_errors)
        report["cleanup_errors"] = cleanup_errors
        if cleanup_errors:
            report["status"] = "HOLD"
        report["private_listener_closed"] = ssh is not None and not listener_errors
        save()
        journal.close()
        signal.signal(signal.SIGTERM, old_term)
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "checks": report["checks"], "scope": report["scope"],
                      "cleanup_errors": cleanup_errors}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
