#!/usr/bin/env python3
"""Execute the original current native gates under one external SSH owner.

The owner must retain its existing endpoint until this complete chain and all
owned cleanup have finished. Every child receives the same --ssh-target; none
creates or closes a private SSH fixture. A HOLD report never authorizes the
external owner to close transport needed by unresolved original durable jobs.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import traceback


SCHEMA = "hepta.runtime.current-native-full-campaign.v1"


def require(value, message):
    if not value:
        raise ValueError(message)


def load_runtime(root, name, commit):
    path = root / "tests" / name
    raw = subprocess.check_output(["/usr/bin/git", "--no-replace-objects", "-C", str(root),
                                   "show", commit + ":tests/" + name])
    require(path.read_bytes() == raw, "full-chain source differs from selected commit: " + name)
    spec = importlib.util.spec_from_file_location(name.replace(".py", ""), path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "output", "codex", "reference", "reference-config",
                 "reference-manifest", "loaded-observer"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "expected-hepta-source", "expected-observer-source",
                 "reference-config-sha256", "reference-manifest-sha256", "model", "ssh-target"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--workspace-inputs", type=Path,
        help="Require the committed native workspace case in this same complete installation chain")
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize
            and sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "complete native gates require the original non-root Linux x86-64 Python -I -B domain")
    require(args.ssh_target and not args.ssh_target.startswith("-")
            and not any(ord(ch) < 32 for ch in args.ssh_target), "invalid externally owned SSH endpoint")
    os.umask(0o077)
    runtime, source, observer = (path.resolve(strict=True) for path in
                                (args.runtime_source, args.hepta, args.loaded_observer))
    output = args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and all(not output.is_relative_to(root)
                                               for root in (runtime, source, observer)),
            "full-chain output must be a new independent directory")
    output.mkdir(mode=0o700)
    report = {"schema": SCHEMA, "status": "HOLD", "commands": [], "checks": {}, "cleanup_errors": [],
        "ssh": {"target": args.ssh_target, "owned_by": "one caller for the complete chain",
                "closed_by_this_process": False, "release_authorized": False},
        "claims": {"original_fourteen_route_and_eleven_hia_tools": False,
                   "original_1146_dual_manifest_protocol": False,
                   "real_fresh_agent_and_original_loaded_candidate": False,
                   "installed_native_workspace_and_recovery": False,
                   "original_published_job_lifecycle": False,
                   "versioned_sixteen_route_lifecycle_qualified": False,
                   "general_runtime_136_handlers_replaced": False,
                   "whole_worker_qualified": False, "production_activated": False}}
    captured = {}
    def save():
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    def interrupted(number, frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        raise InterruptedError("complete native gate owner received " + str(number))
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, interrupted)
    try:
        save()
        require(Path(__file__).resolve() == runtime / "tests/hia_current_native_full_campaign.py",
                "complete campaign is outside the selected Runtime")
        load_runtime(runtime, "hia_current_native_full_campaign.py", args.expected_runtime_source)
        campaign = load_runtime(runtime, "hia_current_native_campaign.py", args.expected_runtime_source)
        consumer = load_runtime(runtime, "hia_current_native_acceptance.py", args.expected_runtime_source)
        common = load_runtime(runtime, "hia_native_helper_mcp_integration.py", args.expected_runtime_source)
        public = load_runtime(runtime, "hia_installed_public_jobs_integration.py", args.expected_runtime_source)
        lifecycle_reader = load_runtime(runtime, "hia_current_native_lifecycle.py", args.expected_runtime_source)
        fresh_reader = load_runtime(runtime, "hia_current_native_agent.py", args.expected_runtime_source)
        loaded_reader = load_runtime(observer, "hia_current_native_agent_loaded.py", args.expected_observer_source)
        protocol_reader = load_runtime(runtime, "hia_current_native_protocol.py", args.expected_runtime_source)
        report["sources"] = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                             "hepta": common.source_identity(source, args.expected_hepta_source)}
        report["loaded_observer"] = common.source_identity(observer, args.expected_observer_source)
        workspace_reader = None
        workspace_options = []
        if args.workspace_inputs is not None:
            workspace_reader = load_runtime(runtime, "hia_current_native_workspace.py", args.expected_runtime_source)
            _, _, frozen_workspace = workspace_reader.read_inputs(runtime, args.workspace_inputs)
            report["workspace_inputs"] = frozen_workspace
            workspace_options = ["--workspace-inputs", args.workspace_inputs]
        proc = Path("/proc") / str(os.getpid())
        proc_raw = (proc / "stat").read_text()
        fields = proc_raw[proc_raw.rindex(")") + 2:].split()
        identity = {"pid": os.getpid(), "uid": proc.stat().st_uid, "state": fields[0],
            "ppid": int(fields[1]), "pgid": int(fields[2]), "session": int(fields[3]),
            "start_ticks": int(fields[19])}
        process_record = {"schema": "hia.current-public-observer-process.v1", "identity": identity,
            "observer_sha256": campaign.pin(Path(__file__).read_bytes())["sha256"],
            "observer_path": str(Path(__file__).resolve()), "executable": str(Path("/proc/self/exe").resolve()),
            "terminal_confirmed": False}
        public.write_json(output / "observer-process.json", process_record)
        report["owned_observer_process"] = process_record
        environment = common.clean_environment()
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        common_args = ["--runtime-source", runtime, "--hepta", source,
            "--expected-runtime-source", args.expected_runtime_source,
            "--expected-hepta-source", args.expected_hepta_source]

        def retain(path):
            raw = public.ordinary(path, 64 << 20)
            identity = campaign.pin(raw)
            require(str(path) not in captured or captured[str(path)] == identity,
                    "original gate report changed during complete chain")
            captured[str(path)] = identity
            return campaign.read_json(raw), identity

        def run(label, script, arguments, destination, expected_schema, timeout):
            require(not destination.exists(), "an original gate would be automatically replayed")
            try:
                consumer.capture_owned([sys.executable, "-I", "-B", script, *arguments],
                    output, label, cwd=runtime, env=environment, timeout=timeout)
            finally:
                path = output / (label + ".command.json")
                if path.exists():
                    report["commands"].append(campaign.read_json(path.read_bytes()))
                save()
            value, identity = retain(destination / "report.json")
            require(value.get("schema") == expected_schema and value.get("status") == "PASS"
                    and value.get("cleanup_errors", []) == [] and value.get("sources") == report["sources"],
                    "original " + label + " did not pass its complete source/cleanup boundary")
            report["checks"][label] = True
            report.setdefault("reports", {})[label] = {"path": str(destination / "report.json"), **identity}
            save()
            return value, identity

        installed_output = output / "installed"
        # Only this new aggregate bound is added. Both original consumer budgets
        # and their inner native/component deadlines remain byte-for-byte fixed.
        run("installed_campaign", runtime / "tests/hia_current_native_campaign.py",
            [*common_args, "--output", installed_output, "--ssh-target", args.ssh_target, *workspace_options],
            installed_output, "hepta.runtime.current-native-campaign.v2",
            campaign.ACCEPTANCE_OBSERVER_SECONDS + campaign.LIFECYCLE_OBSERVER_SECONDS + 60)
        acceptance_path = installed_output / "acceptance/report.json"
        acceptance, acceptance_pin = retain(acceptance_path)
        lifecycle_reader.validate_parent(acceptance, args.expected_runtime_source, args.expected_hepta_source)
        campaign.acceptance_parent(acceptance, report["sources"], acceptance["native_catalog_sha256"])
        if workspace_reader is not None:
            workspace_reader.require_completed(acceptance, report["workspace_inputs"])
            report["checks"]["requested_workspace_bound_to_same_installation"] = True
        admission = acceptance["worker_installation_admission"]
        lifecycle, _ = retain(installed_output / "lifecycle/report.json")
        require(lifecycle.get("schema") == "hepta.runtime.current-native-published-job-lifecycle.v2"
                and lifecycle.get("status") == "PASS" and lifecycle.get("cleanup_errors") == []
                and lifecycle.get("worker_installation_admission") == admission,
                "original lifecycle did not retain the same complete mode-8 installation")
        selected, binding = acceptance["distribution_inputs"][0], acceptance["installed_binding"]
        installation = acceptance_path.parent / "private/native-installation"
        original_config = campaign.read_json(public.ordinary(installation / "runtime-config.json", 64 << 20))
        require(original_config["hosts"][consumer.HOST]["ssh_target"] == args.ssh_target,
                "complete campaign installation selected another SSH endpoint")
        parent_args = ["--parent-report", acceptance_path, "--parent-report-sha256", acceptance_pin["sha256"]]
        protocol_output = output / "protocol"
        protocol, _ = run("protocol", runtime / "tests/hia_current_native_protocol.py",
            [*common_args, *parent_args, "--reference", args.reference,
             "--reference-config", args.reference_config, "--reference-config-sha256", args.reference_config_sha256,
             "--reference-manifest", args.reference_manifest, "--reference-manifest-sha256", args.reference_manifest_sha256,
             "--service", Path(selected["depot"]) / "hia-mcp-service",
             "--service-sha256", selected["members"]["hia-mcp-service"]["sha256"],
             "--native-config", installation / "runtime-config.json",
             "--native-config-sha256", binding["runtime_config_sha256"],
             "--native-manifest", Path(binding["controller_directory"]) / "hia-controller.json",
             "--native-manifest-sha256", binding["controller_manifest_sha256"], "--output", protocol_output],
            protocol_output, "hepta.runtime.current-native-dual-manifest-protocol.v2", 2 * 1146 * 90 + 300)
        require(protocol.get("actual_endpoint_processes") == 2292
                and protocol.get("original_execution_exit") == protocol.get("original_reader_exit") == 0
                and protocol.get("worker_installation_admission") == admission,
                "original complete protocol gate changed its scope or installation")
        agent_output = output / "agent"
        agent, agent_pin = run("fresh_agent", runtime / "tests/hia_current_native_agent.py",
            [*common_args, *parent_args, "--codex", args.codex, "--model", args.model, "--output", agent_output],
            agent_output, "hepta.runtime.current-native-fresh-agent.v2", fresh_reader.MODEL_WALL_SECONDS + 600)
        loaded_reader.validate_agent_parent(agent, report["sources"])
        require(agent.get("worker_installation_admission") == admission,
                "fresh Agent selected another native installation")
        loaded_output = output / "loaded"
        loaded, _ = run("loaded_candidate", observer / "tests/hia_current_native_agent_loaded.py",
            [*common_args, "--expected-observer-source", args.expected_observer_source,
             "--agent-report", agent_output / "report.json", "--agent-report-sha256", agent_pin["sha256"],
             "--output", loaded_output], loaded_output, "hepta.runtime.current-native-agent-loaded.v2",
            loaded_reader.OBSERVER_RPC_SECONDS + loaded_reader.CLEANUP_SECONDS + 60)
        require(loaded.get("claims", {}).get("agent_candidate_live_loaded_memory_bytes_proved") is True
                and loaded.get("actor") == "observer" and loaded.get("second_model_turn") is False
                and loaded.get("worker_installation_admission") == admission,
                "original loaded-code proof is incomplete or belongs to another installation")
        for path, identity in captured.items():
            require(campaign.pin(public.ordinary(Path(path), 64 << 20)) == identity,
                    "original pinned gate report changed at full-chain readback")
        require(common.source_identity(runtime, args.expected_runtime_source) == report["sources"]["runtime"]
                and common.source_identity(source, args.expected_hepta_source) == report["sources"]["hepta"]
                and common.source_identity(observer, args.expected_observer_source) == report["loaded_observer"],
                "full-chain source tuple changed")
        if workspace_reader is not None:
            workspace_reader.require_completed(acceptance, report["workspace_inputs"])
            report["claims"]["installed_native_workspace_and_recovery"] = True
        report["worker_installation_admission"] = admission
        report["captured_reports"] = captured
        report["checks"]["same_original_parents_source_installation_and_complete_reports"] = True
        report["claims"].update(original_fourteen_route_and_eleven_hia_tools=True,
            original_1146_dual_manifest_protocol=True, real_fresh_agent_and_original_loaded_candidate=True,
            original_published_job_lifecycle=True)
        report["ssh"]["release_authorized"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        # This process owns no SSH daemon. Its caller retains the one original
        # owner on HOLD, including after interrupted child process closure.
        save()
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "ssh_owner_release_authorized": report["ssh"]["release_authorized"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
