#!/usr/bin/env python3
"""Own one current-source installed acceptance and its original-job lifecycle.

The temporary SSH endpoint outlives both independent consumers. Their source,
installation and report checks remain unchanged; only this outer process owns
the temporary transport and its cleanup. The historical F/D profile is separate.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import traceback


SCHEMA = "hepta.runtime.current-native-candidate.v1"
PROFILE = "committed_seven_roots_and_derived_native_frontend"
HIA_TOOLS = frozenset(("hia_describe", "hia_artifact", "hia_read", "hia_context",
    "hia_inspect", "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate",
    "hia_adopt", "hia_rollback"))
PIN_PATH = ".github/hia-current-native-candidate.json"
# Aggregate observers include the existing public default/false builds, native
# installation, and original full launch/cancel producers. Every inner native
# deadline remains in its unchanged consumer, including cold 180 + 3 seconds.
ACCEPTANCE_OBSERVER_SECONDS = 43200
LIFECYCLE_OBSERVER_SECONDS = 8100
# Existing model 1800, installed checker admission 180, and cold observer 180.
# The two lifecycle barriers consume the original model/tool windows.
FRESH_AGENT_OBSERVER_SECONDS = 2160


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read_json(raw):
    def fields(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON field: " + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError("nonfinite JSON value: " + value)
    return json.loads(raw, object_pairs_hook=fields, parse_constant=constant)


def candidate(document):
    require(type(document) is dict and set(document) == {"schema", "profile", "target", "hepta"},
            "current candidate must contain the complete explicit profile")
    require(document["schema"] == SCHEMA and document["profile"] == PROFILE
            and document["target"] == "linux-x86_64", "unsupported current native profile")
    selected = document["hepta"]
    require(type(selected) is dict and set(selected) == {"commit", "tree", "catalog_sha256"},
            "current candidate source identity is incomplete")
    for name, length in (("commit", 40), ("tree", 40), ("catalog_sha256", 64)):
        require(type(selected[name]) is str
                and re.fullmatch("[0-9a-f]{" + str(length) + "}", selected[name]) is not None,
                "invalid complete current candidate " + name)
    return selected


def catalogs(selected, native_raw, runtime_raw, deploy_raw):
    require(native_raw == runtime_raw and pin(native_raw)["sha256"] == selected["catalog_sha256"],
            "current Runtime and Hepta catalog bytes must match the frozen digest")
    catalog, deploy = read_json(native_raw), read_json(deploy_raw)
    tools = catalog.get("tools")
    require(type(tools) is list and len(tools) == 11
            and {row.get("name") for row in tools if type(row) is dict} == HIA_TOOLS,
            "current catalog must contain exactly the eleven HIA tools")
    deployed = deploy.get("tools")
    require(type(deployed) is list and len(deployed) == 11
            and all(type(row) is dict and row.get("name") in HIA_TOOLS
                    and row.get("title") == row["name"].replace("_", " ").upper() for row in deployed)
            and len({row["name"] for row in deployed}) == 11,
            "deployment catalog must contain each named tool and its fixed title once")
    native_by_name = {row["name"]: row for row in tools}
    deployed_by_name = {row["name"]: {key: value for key, value in row.items() if key != "title"}
                        for row in deployed}
    require(deploy.get("schema") == "hepta-native-tool-contract-v1"
            and type(deploy.get("tool_count")) is int and deploy["tool_count"] == 11
            and deploy.get("catalog_sha256") == selected["catalog_sha256"]
            and deployed_by_name == native_by_name,
            "deployment contract differs from the complete catalog")
    return {"native": pin(native_raw), "runtime": pin(runtime_raw), "deployment": pin(deploy_raw),
            "tools": sorted(HIA_TOOLS)}


def acceptance_parent(parent, sources, catalog_sha256):
    require(parent.get("schema") == "hepta.runtime.current-native-installed-consumer.v1"
            and parent.get("status") == "PASS" and parent.get("cleanup_errors") == [],
            "installed acceptance did not pass with confirmed cleanup")
    require(parent.get("sources") == sources
            and parent.get("legacy_runtime_catalog_identical") is True
            and parent.get("native_catalog_sha256") == catalog_sha256
            and parent.get("legacy_runtime_catalog_sha256") == catalog_sha256,
            "installed acceptance changed the common source or catalog")


def fresh_agent_parent(parent, sources, acceptance_pin):
    require(parent.get("schema") == "hepta.runtime.current-native-fresh-agent.v1"
            and parent.get("status") == "PASS" and parent.get("cleanup_errors") == []
            and parent.get("sources") == sources
            and {key: parent.get("parent", {}).get(key) for key in ("sha256", "bytes")} == acceptance_pin,
            "fresh Agent did not consume this exact installed acceptance")
    claims = parent.get("claims", {})
    require(all(claims.get(name) is True for name in (
                "real_fresh_agent", "agent_candidate_reexecutes_after_service_restart",
                "agent_candidate_live_loaded_memory_bytes_proved",
                "current_candidate_executes_after_restart_before_rollback",
                "current_baseline_executes_after_actual_rollback"))
            and claims.get("worker_evaluate_live_mapping_proved") is False,
            "fresh Agent omitted an actual first-milestone proof or changed its actor scope")
    require(parent.get("checks", {}).get("same_release_installed_checker_admitted_before_model") is True,
            "fresh Agent lacks its actual common-release checker admission")


def load_runtime(root, name, expected_source):
    path = root / "tests" / name
    expected = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                       "show", expected_source + ":tests/" + name])
    require(path.read_bytes() == expected, "campaign dependency differs from exact Runtime source: " + name)
    spec = importlib.util.spec_from_file_location(name.replace(".py", ""), path)
    module = importlib.util.module_from_spec(spec)
    # -B prevents writes, but it still permits timestamp-valid bytecode reads.
    # Execute the exact admitted source buffer rather than a cached substitute.
    exec(compile(expected, str(path), "exec", dont_inherit=True), module.__dict__)
    return module



def reread_installed_modes(parent, parent_path, public, catalog):
    """Rebind every installer file and its originally recorded physical mode."""
    installation = parent_path.parent / "private/native-installation"
    base = read_json(public.ordinary(parent_path.parent / "private/input-runtime-config.json", 1 << 20, mode=0o600))
    config_path, config, manifest, binding = public.installed_binding(installation, base, catalog)
    require(binding == parent["installed_binding"], "original installed Worker/controller bytes changed")
    paths = [config_path, manifest, installation / "hia-agent-worker", installation / "worker.json",
             *(Path(binding["controller_directory"]) / name for name in binding["roles"])]
    modes = parent.get("installed_file_modes")
    require(type(modes) is dict and set(modes) == {str(path) for path in paths}
            and all(type(modes[str(path)]) is int and path.lstat().st_mode & 0o7777 == modes[str(path)]
                    for path in paths), "original installed file modes changed or were never retained")
    return config


def reread_depot(depot, members, original_modes, original_mode):
    import stat
    require(depot.resolve(strict=True) == depot and stat.S_ISDIR(depot.lstat().st_mode)
            and type(original_mode) is int and original_mode == 0o500
            and depot.lstat().st_mode & 0o7777 == original_mode
            and {path.name for path in depot.iterdir()} == set(members)
            and original_modes == {name: row["mode"] for name, row in members.items()},
            "native depot inventory or original package modes changed")
    for name, expected in members.items():
        path = depot / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_mode & 0o7777 == expected["mode"], "unsafe installed native depot member: " + name)
        raw = path.read_bytes()
        after = path.lstat()
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(all(getattr(info, field) == getattr(after, field) for field in fields)
                and pin(raw) == {key: expected[key] for key in ("bytes", "sha256")},
                "installed native depot bytes or mode changed: " + name)


def read_original_acceptance(path, expected_pin, sources, catalog, source, common, consumer, public, lifecycle):
    """Reuse one actual same-source parent only after full original input readback."""
    raw = public.ordinary(path, 64 << 20)
    require(pin(raw)["sha256"] == expected_pin, "original acceptance report pin differs")
    parent = lifecycle.validate_parent(read_json(raw), sources["runtime"]["commit"], sources["hepta"]["commit"])
    acceptance_parent(parent, sources, pin(catalog)["sha256"])
    from tools.hia_cold_compiler import read_cold_build_inputs
    from tools.hia_native_cold_chain import collection_members
    from tools.qualify_hia_native_default_distribution import producer_inputs
    original = parent["distribution_inputs"]
    require(type(original) is list and len(original) == 2, "parent omitted a public native build")
    default_raw = public.ordinary(path.parent / "default-distribution/result.json", 64 << 20)
    require(pin(default_raw) == parent["public_default_report"], "original public producer report changed")
    cases = consumer.validate_default_report(read_json(default_raw), sources["hepta"]["commit"])
    for selected, case in zip(original, cases, strict=True):
        package = Path(selected["package"])
        package_raw = common.ordinary_bytes(package, 512 << 20, single_link=False)
        members, _ = collection_members(package_raw, selected["package_sha256"])
        require({name: consumer.content(row) for name, row in members.items()} == selected["members"],
                "original report differs from the full native package inventory")
        reread_depot(Path(selected["depot"]), members, selected.get("member_modes"), selected.get("depot_mode"))
        inputs = read_cold_build_inputs(Path(selected["cold_report"]))
        require(inputs.source_head == sources["hepta"]["commit"] and str(inputs.compiler) == selected["compiler"],
                "original cold/compiler/source relationship changed")
        construction = package.parent.parent
        receipt_raw = public.ordinary(construction / "distribution.json", 64 << 20)
        require(pin(receipt_raw) == selected["native_receipt"], "original distribution receipt changed")
        consumer.validate_distribution_receipt(read_json(receipt_raw), source, construction)
        wheel = Path(selected["wheel_path"])
        require(pin(public.ordinary(wheel, 512 << 20)) == selected["wheel"]
                and str(wheel) == case["actual_native_adapter_calls"][0]["wheel"],
                "original physical native wheel differs")
        _, _, archive, _ = producer_inputs(source, wheel, construction / "wheel/build.json",
                                           inputs.compiler, Path(selected["cold_report"]))
        require(archive["wheel"] == selected["wheel"], "original whole-wheel source/cold admission differs")
        inputs.unchanged()
    config = reread_installed_modes(parent, path, public, catalog)
    require(public.ordinary(path, 64 << 20) == raw, "original parent changed during physical admission")
    return parent, pin(raw), config


def retain_installed_images(output, parent, public):
    """Export only admitted image bytes, never the private SSH material."""
    binding = parent["installed_binding"]
    controller = Path(binding["controller_directory"])
    installation = controller.parent.parent
    selected = {name: (controller / name, expected)
                for name, expected in binding["roles"].items()}
    for name, field in (("hia-agent-worker", "worker_entry_sha256"),
                        ("worker.json", "worker_profile_sha256")):
        path = installation / name
        raw = public.ordinary(path, 64 << 20)
        require(pin(raw)["sha256"] == binding[field], "installed export input changed: " + name)
        selected[name] = (path, pin(raw))
    service = Path(parent["distribution_inputs"][0]["depot"]) / "hia-mcp-service"
    service_pin = parent["distribution_inputs"][0]["members"]["hia-mcp-service"]
    selected["hia-mcp-service"] = (service, {key: service_pin[key] for key in ("bytes", "sha256")})
    destination = output / "installed-images"
    destination.mkdir(mode=0o700)
    retained = {}
    for name, (path, expected) in selected.items():
        require(Path(name).name == name and name not in (".", ".."), "unsafe installed image name")
        raw = public.ordinary(path, 64 << 20)
        require(pin(raw) == expected, "complete installed export input changed: " + name)
        target = destination / name
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(0o400)
        retained[name] = {"original_path": str(path), **expected}
    (destination / "manifest.json").write_text(json.dumps(retained, indent=2, sort_keys=True) + "\n")
    return retained


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    parser.add_argument("--codex", type=Path)
    parser.add_argument("--model")
    parser.add_argument("--actor-config", type=Path)
    parser.add_argument("--actor-config-sha256")
    parser.add_argument("--checker-release", type=Path)
    parser.add_argument("--checker-release-sha256")
    parser.add_argument("--acceptance-report", type=Path)
    parser.add_argument("--acceptance-report-sha256")
    connection = parser.add_mutually_exclusive_group(required=True)
    connection.add_argument("--ssh-target")
    connection.add_argument("--allow-disposable-sshd", action="store_true")
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "current campaign requires Python -I -B with assertions enabled")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "current campaign requires a non-root Linux x86-64 operator")
    if args.allow_disposable_sshd:
        require(os.environ.get("GITHUB_ACTIONS") == "true"
                and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
                "disposable sshd is restricted to the selected GitHub-hosted runner")
    else:
        require(args.ssh_target and not args.ssh_target.startswith("-")
                and not any(ord(ch) < 32 for ch in args.ssh_target), "invalid existing SSH endpoint")
    os.umask(0o077)
    runtime, source, output = (path.absolute() for path in (args.runtime_source, args.hepta, args.output))
    require(runtime.resolve(strict=True) == runtime and source.resolve(strict=True) == source,
            "source paths must be canonical")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(runtime)
            and not output.is_relative_to(source), "campaign output must be a new independent directory")
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-native-campaign.v1", "status": "HOLD",
        "profile": PROFILE, "commands": [], "checks": {}, "cleanup_errors": [],
        "claims": {"production_activated": False, "general_136_routes_replaced": False,
                   "historical_F_D_qualified": False, "historical_1146_protocol_qualified": False,
                   "whole_worker_qualified": False, "first_fresh_agent_milestone": False,
                   "worker_evaluate_live_mapping_proved": False}}
    ssh = None
    original_term = signal.getsignal(signal.SIGTERM)
    def terminate(signum, frame):
        raise InterruptedError("campaign received SIGTERM")
    signal.signal(signal.SIGTERM, terminate)
    def save():
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    save()
    try:
        require(args.codex is not None and args.model and args.checker_release is not None
                and args.checker_release_sha256,
                "first milestone requires the actual configured CLI/model and pinned common-release checker")
        require((args.actor_config is None) == (args.actor_config_sha256 is None),
                "remote actor selection requires its exact file pin")
        require((args.acceptance_report is None) == (args.acceptance_report_sha256 is None)
                and (args.acceptance_report is None or not args.allow_disposable_sshd),
                "reused acceptance requires its exact SHA and the original persistent SSH endpoint")
        require(Path(__file__).absolute() == runtime / "tests/hia_current_native_campaign.py"
                and Path(__file__).read_bytes() == subprocess.check_output(["git", "--no-replace-objects",
                    "-C", str(runtime), "show", args.expected_runtime_source + ":tests/hia_current_native_campaign.py"]),
                "campaign differs from the exact Runtime source")
        require(subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime),
                    "rev-parse", "HEAD"], text=True).strip() == args.expected_runtime_source,
                "Runtime HEAD differs before loading campaign dependencies")
        common = load_runtime(runtime, "hia_native_helper_mcp_integration.py", args.expected_runtime_source)
        consumer = load_runtime(runtime, "hia_current_native_acceptance.py", args.expected_runtime_source)
        public = load_runtime(runtime, "hia_installed_public_jobs_integration.py", args.expected_runtime_source)
        report["sources"] = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                             "hepta": common.source_identity(source, args.expected_hepta_source)}
        raw = (runtime / PIN_PATH).read_bytes()
        selected = candidate(read_json(raw))
        require(selected["commit"] == args.expected_hepta_source
                and selected["tree"] == subprocess.check_output(["git", "--no-replace-objects",
                    "-C", str(source), "rev-parse", "HEAD^{tree}"], text=True).strip(),
                "selected Hepta commit or tree differs from the current candidate")
        report["candidate"] = {"path": PIN_PATH, **pin(raw), "selection": selected}
        report["catalogs"] = catalogs(selected,
            (source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes(),
            (runtime / "src/mcp/hia_tool_catalog.json").read_bytes(),
            (runtime / "deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes())
        environment = common.clean_environment()
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        if args.allow_disposable_sshd:
            ssh = common.DisposableSSH(private, output, environment)
            ssh.start()
            target, environment = ssh.target, ssh.env
        else:
            target = args.ssh_target
        report["ssh"] = {"target": target, "disposable_owned_by_campaign": ssh is not None,
                         "shared_by_original_consumers": True}
        save()
        common_args = ["--runtime-source", runtime, "--hepta", source,
                       "--expected-runtime-source", args.expected_runtime_source,
                       "--expected-hepta-source", args.expected_hepta_source]
        acceptance = output / "acceptance" if args.acceptance_report is None else args.acceptance_report.resolve(strict=True).parent
        lifecycle = output / "lifecycle"
        if args.acceptance_report is not None:
            require(args.acceptance_report.resolve(strict=True).name == "report.json",
                    "select the original complete acceptance report, not a renamed subset")
            common.prepare_source_imports([source, runtime], private / "parent-import-cache")
            sys.path.insert(0, str(source))
            original_lifecycle = load_runtime(runtime, "hia_current_native_lifecycle.py", args.expected_runtime_source)
            parent, original_pin, config = read_original_acceptance(acceptance / "report.json",
                args.acceptance_report_sha256, report["sources"],
                (source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes(),
                source, common, consumer, public, original_lifecycle)
            require(config["hosts"][consumer.HOST]["ssh_target"] == target,
                    "reused acceptance selected another persistent SSH endpoint")
            report["reused_acceptance"] = {"path": str(acceptance / "report.json"), **original_pin,
                                         "physical_source_cold_wheel_package_and_installed_modes_reread": True}
            report["checks"]["acceptance"] = True
            save()
        for label, script, arguments, timeout in (
            ("acceptance", "hia_current_native_acceptance.py",
             [*common_args, "--output", acceptance, "--ssh-target", target], ACCEPTANCE_OBSERVER_SECONDS),
            ("lifecycle", "hia_current_native_lifecycle.py", None, LIFECYCLE_OBSERVER_SECONDS)):
            if label == "acceptance" and args.acceptance_report is not None:
                continue
            if label == "lifecycle":
                parent_raw = (acceptance / "report.json").read_bytes()
                parent = read_json(parent_raw)
                acceptance_parent(parent, report["sources"], selected["catalog_sha256"])
                report["parent_acceptance"] = pin(parent_raw)
                arguments = [*common_args, "--parent-report", acceptance / "report.json",
                    "--parent-report-sha256", pin(parent_raw)["sha256"], "--output", lifecycle]
            try:
                consumer.capture_owned([sys.executable, "-I", "-B", runtime / "tests" / script, *arguments],
                    output, label, cwd=runtime, env=environment, timeout=timeout)
            finally:
                captured = output / (label + ".command.json")
                if captured.exists():
                    report["commands"].append(read_json(captured.read_bytes()))
                save()
            actual = read_json(((acceptance if label == "acceptance" else lifecycle) / "report.json").read_bytes())
            require(actual.get("status") == "PASS" and actual.get("cleanup_errors") == [],
                    label + " did not pass with confirmed cleanup")
            require(actual["sources"] == report["sources"], label + " source tuple changed")
            report["checks"][label] = True
            save()
        require(pin((acceptance / "report.json").read_bytes()) == report["parent_acceptance"],
                "parent report changed during lifecycle qualification")
        report["installed_images"] = retain_installed_images(output, parent, public)
        require(common.source_identity(runtime, args.expected_runtime_source) == report["sources"]["runtime"]
                and common.source_identity(source, args.expected_hepta_source) == report["sources"]["hepta"],
                "source tuple changed after the complete campaign")
        report["checks"]["same_parent_and_complete_installed_images_retained"] = True
        report["lifecycle_report"] = pin((lifecycle / "report.json").read_bytes())
        agent_output = output / "fresh-agent"
        agent_arguments = [*common_args, "--parent-report", acceptance / "report.json",
            "--parent-report-sha256", report["parent_acceptance"]["sha256"], "--output", agent_output,
            "--codex", args.codex, "--model", args.model, "--checker-release", args.checker_release,
            "--checker-release-sha256", args.checker_release_sha256]
        if args.actor_config is not None:
            agent_arguments += ["--actor-config", args.actor_config, "--actor-config-sha256", args.actor_config_sha256]
        try:
            consumer.capture_owned([sys.executable, "-I", "-B", runtime / "tests/hia_current_native_agent.py",
                                    *agent_arguments], output, "fresh-agent", cwd=runtime,
                                   env=environment, timeout=FRESH_AGENT_OBSERVER_SECONDS)
        finally:
            captured = output / "fresh-agent.command.json"
            if captured.exists():
                report["commands"].append(read_json(captured.read_bytes()))
            save()
        agent_raw = (agent_output / "report.json").read_bytes()
        fresh_agent_parent(read_json(agent_raw), report["sources"], report["parent_acceptance"])
        require(pin((acceptance / "report.json").read_bytes()) == report["parent_acceptance"],
                "original acceptance changed during fresh Agent qualification")
        require(common.source_identity(runtime, args.expected_runtime_source) == report["sources"]["runtime"]
                and common.source_identity(source, args.expected_hepta_source) == report["sources"]["hepta"],
                "source tuple changed during the actual fresh Agent")
        report["fresh_agent_report"] = pin(agent_raw)
        report["checks"]["fresh_agent_same_installation_actual_machine_proof_and_lifecycle_execution"] = True
        report["claims"]["first_fresh_agent_milestone"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if ssh is not None:
            try:
                report["cleanup_errors"].extend(ssh.close())
            except BaseException as exc:
                report["cleanup_errors"].append(str(exc))
        if report["cleanup_errors"]:
            report["status"] = "HOLD"
        try:
            save()
        finally:
            signal.signal(signal.SIGTERM, original_term)
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
