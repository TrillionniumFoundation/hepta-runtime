#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Prepare the explicit word64 wrapper from unchanged M3 and installed sources.

The M3 payload keeps its closed namespace. A new installed-only child prepares
wrapper metadata outside that namespace. No compiler or generated target is
entered by this preparation, and no earlier MCP qualification is transferred.
"""
from __future__ import annotations

import copy
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_private_release as base
import hia_installed_worker_entry as entry
import prepare_hia_installed_m3_compiler as m3

PROFILE = "installed-module-m3-word64-workspace-elf-v1"
SCHEMA = "hepta.runtime.installed-word64-preparation.v1"
WRAPPER_SCHEMA = "hepta.hia.installed-word64-workspace.v1"
IDENTITY_SCHEMA = "hepta.hia.installed-word64-workspace-identity.v1"
WORKER_SECONDS = 120
TRANSPORT_SECONDS = 180
WORKER_MEMORY = 1073741824


def same(left, right):
    return m3.same(left, right)


def worker_argv(profile):
    """Keep the existing complete Worker argv and its empty helper selection."""
    fields = {"host", "python_executable", "working_directory", "state_root", "artifact_roots",
        "worker_sha256", "backend_sha256", "catalog_sha256", "timeout_seconds",
        "memory_max_bytes", "selfhost_compiler_manifest", "selfhost_compiler_sha256",
        "selfhost_module_profile"}
    base.require(type(profile) is dict and set(profile) == fields
        and profile["host"] == "loopback" and profile["selfhost_module_profile"] == PROFILE
        and type(profile["timeout_seconds"]) is int and profile["timeout_seconds"] == WORKER_SECONDS
        and type(profile["memory_max_bytes"]) is int and profile["memory_max_bytes"] == WORKER_MEMORY,
        "word64 Worker changed its explicit profile, helper absence or original bounds")
    base.require(type(profile["artifact_roots"]) is list and len(profile["artifact_roots"]) == 1,
        "word64 qualification requires its single original artifact root")
    for name in ("worker_sha256", "backend_sha256", "catalog_sha256", "selfhost_compiler_sha256"):
        pin = profile[name]
        base.require(type(pin) is str and len(pin) == 64
            and all(letter in "0123456789abcdef" for letter in pin),
            "word64 Worker requires exact lowercase identity pins")
    for value in (profile["python_executable"], profile["working_directory"], profile["state_root"],
                  profile["artifact_roots"][0], profile["selfhost_compiler_manifest"]):
        base.require(type(value) is str and "\0" not in value and "\\" not in value
            and Path(value).is_absolute() and ".." not in Path(value).parts
            and Path(value).as_posix() == value, "word64 Worker requires canonical absolute paths")
    argv = [profile["python_executable"], *entry.WORKER_PREFIX,
        "--state-root", profile["state_root"],
        "--expected-worker-sha256", profile["worker_sha256"],
        "--expected-backend-sha256", profile["backend_sha256"],
        "--expected-catalog-sha256", profile["catalog_sha256"],
        "--artifact-root", profile["artifact_roots"][0],
        "--selfhost-compiler-manifest", profile["selfhost_compiler_manifest"],
        "--selfhost-compiler-sha256", profile["selfhost_compiler_sha256"],
        "--selfhost-module-profile", PROFILE, "--request-json-stdin"]
    entry.check_installed_word64_arguments(argv[6:],
        manifest_path=profile["selfhost_compiler_manifest"],
        state_root=profile["state_root"], artifact_root=profile["artifact_roots"][0])
    return argv


def discovery_argv(launcher):
    config = launcher["configuration"]
    selected = config["object_compiler"]
    base.require(config["mode"] == "worker" and selected["profile"] == PROFILE,
        "word64 discovery needs its own prepared installed wrapper")
    argv = [launcher["path"], *entry.WORKER_PREFIX, "--installation-manifest",
        "--selfhost-compiler-manifest", selected["manifest_path"],
        "--selfhost-compiler-sha256", selected["manifest_identity"]["sha256"],
        "--selfhost-module-profile", PROFILE]
    entry.check_installed_word64_arguments(argv[6:],
        manifest_path=selected["manifest_path"], state_root=config["state_root"],
        artifact_root=config["artifact_root"])
    return argv


def metadata_launcher(path, configuration, python):
    """Embed the exact Runtime entry; the child imports Hepta only from its wheel."""
    python = Path(python).resolve(strict=True)
    raw = base.capture(Path(entry.__file__).resolve(strict=True))[0]
    configuration = copy.deepcopy(configuration)
    configuration["python"] = {"path": str(python), "identity": base.capture(python)[1]}
    shebang = ("#!" + str(python) + " -ISB\n").encode()
    base.require(" " not in str(python) and "\n" not in str(python) and len(shebang) < 256,
        "installed preparation interpreter cannot form the original bounded shebang")
    body = shebang + raw.split(b"\n", 1)[1] + (
        "\nif __name__ == '__main__':\n"
        "    value = bound_word64_preparation(" + repr(configuration) + ")\n"
        "    sys.stdout.buffer.write(canonical(value) + b'\\n')\n"
        "    sys.stdout.buffer.flush()\n").encode()
    base.write_new(Path(path), body, 0o700)
    return {"path": str(path), "identity": base.capture(Path(path))[1],
        "configuration": configuration, "template_sha256": base.sha256(raw)}


def metadata_owner_originals(process, output, launcher, cwd, environment, seconds, implementation_sha256):
    """Bind preparation to its original bounded child, receipt and kernel exit."""
    output = Path(output)
    retained = {}
    for name in ("wrapper.owner.json", "wrapper.owner.json.request.json",
                 "wrapper.owner.json.stdout.log", "wrapper.owner.json.stderr.log"):
        raw, pin = base.capture(output / name, maximum=4 << 20)
        retained[name] = {"raw": raw, "identity": pin}
    terminal = base.document(retained["wrapper.owner.json"]["raw"])
    request = base.document(retained["wrapper.owner.json.request.json"]["raw"])
    added = {"supervisor_returncode", "receipt_sha256"}
    base.require(type(process) is dict and type(terminal) is dict
        and set(process) == set(terminal) | added
        and same({name: value for name, value in process.items() if name not in added}, terminal)
        and process.get("schema") == request.get("schema") == "hepta.hia.selfhost-process-owner.v1"
        and process.get("receipt_sha256") == retained["wrapper.owner.json"]["identity"]["sha256"]
        and process.get("request_sha256") == retained["wrapper.owner.json.request.json"]["identity"]["sha256"]
        and process.get("implementation_sha256") == request.get("implementation_sha256") == implementation_sha256
        and process.get("status") == "OWNED_PROCESS_COMPLETED"
        and type(process.get("returncode")) is int and process["returncode"] == 0
        and type(process.get("supervisor_returncode")) is int and process["supervisor_returncode"] == 0
        and process.get("qualification_started") is True and process.get("subreaper_enabled") is True
        and process.get("exit_observed_before_deadline") is True and process.get("timed_out") is False
        and process.get("event_overflow") is False and process.get("interrupted_signals") == [],
        "metadata preparation lacks its complete original successful owner")
    for value in (process, request):
        base.require(type(value.get("qualification_seconds")) in (int, float)
            and 0 < value["qualification_seconds"] <= 120 and value["qualification_seconds"] == seconds
            and type(value.get("cleanup_seconds")) is int and value["cleanup_seconds"] == 3
            and type(value.get("parent_pid")) is int and value["parent_pid"] == os.getpid(),
            "metadata preparation changed its original parent or shared deadline")
    base.require(request.get("command") == [launcher["path"]] and request.get("cwd") == str(cwd)
        and same(request.get("env"), dict(environment))
        and request.get("stdout_path") == str(output / "wrapper.stdout.json")
        and request.get("stderr_path") == str(output / "wrapper.stderr.log")
        and request.get("receipt_path") == str(output / "wrapper.owner.json")
        and type(request.get("started_ns")) is int and request["started_ns"] > 0
        and type(request.get("deadline_ns")) is int
        and request["deadline_ns"] - request["started_ns"] == int(seconds * 1_000_000_000),
        "metadata preparation command, environment, files or exact duration changed")
    cleanup = process.get("cleanup")
    base.require(type(cleanup) is dict
        and all(cleanup.get(name) is True for name in ("complete", "observed_echild", "leader_reaped"))
        and cleanup.get("deadline_exceeded") is False
        and cleanup.get("errors") == cleanup.get("remaining_direct_children") == []
        and type(cleanup.get("elapsed_ns")) is int and 0 <= cleanup["elapsed_ns"] < 3_000_000_000,
        "metadata preparation has no complete ECHILD descendant cleanup")
    child, supervisor = process.get("qualification_pid"), process.get("supervisor_pid")
    births, events = process.get("direct_and_adopted_children"), process.get("events")
    base.require(type(child) is int and child > 0 and type(supervisor) is int and supervisor > 0
        and type(births) is list and len(births) <= 4096
        and type(events) is list and len(events) <= 16384,
        "metadata preparation lacks its bounded actual process inventory")
    leaders = [row for row in births if type(row) is dict and row.get("pid") == child]
    exits = [row for row in events if type(row) is dict and row.get("kind") == "qualification_exit_observed"]
    reaps = [row for row in events if type(row) is dict
             and row.get("kind") == "owned_child_reaped" and row.get("pid") == child]
    base.require(len(leaders) == len(exits) == len(reaps) == 1
        and set(leaders[0]) == {"pid", "ppid", "pgid", "sid", "start_ticks"}
        and all(type(value) is int and value > 0 for value in leaders[0].values())
        and leaders[0]["ppid"] == supervisor
        and leaders[0]["pgid"] == leaders[0]["sid"] == supervisor
        and type(exits[0].get("pid")) is int and exits[0]["pid"] == child
        and type(exits[0].get("si_code")) is int and exits[0]["si_code"] == os.CLD_EXITED
        and type(exits[0].get("si_status")) is int and exits[0]["si_status"] == 0
        and type(exits[0].get("monotonic_ns")) is int
        and request["started_ns"] <= exits[0]["monotonic_ns"] < request["deadline_ns"]
        and type(reaps[0].get("returncode")) is int and reaps[0]["returncode"] == 0
        and type(reaps[0].get("start_ticks")) is int and reaps[0]["start_ticks"] == leaders[0]["start_ticks"],
        "metadata preparation did not observe and reap its original child before its deadline")
    return {name: row["identity"] for name, row in retained.items()}


def prepare(hepta, output, *, sources, installed_root, installed_files,
            module_manifest, module_manifest_sha256, helper_manifests, compiler,
            cold_report, python, cwd, forbidden_source_roots, state_root, artifact_root,
            environment, deadline):
    """Share one original preparation deadline; retain the actual metadata owner."""
    m3.remaining(deadline)
    hepta, output, installed_root, cwd = map(Path, (hepta, output, installed_root, cwd))
    base.require(output.is_absolute() and output.resolve() == output and not output.exists()
        and not output.is_relative_to(hepta) and not output.is_relative_to(installed_root),
        "word64 preparation needs a fresh external output")
    before = base.source_snapshot(hepta, sources["commit"])
    base.require(same(before, sources) and same(entry.inventory(installed_root), installed_files),
        "word64 source or installed wheel changed before preparation")
    output.mkdir(mode=0o700)
    native, observations = output / "native", output / "metadata-observations"
    native.mkdir(mode=0o700)
    observations.mkdir(mode=0o700)
    original = m3.prepare(hepta, native / "m3", sources=sources, installed_files=installed_files,
        module_manifest=module_manifest, module_manifest_sha256=module_manifest_sha256,
        helper_manifests=helper_manifests, compiler=compiler, cold_report=cold_report,
        deadline=deadline)
    m3.remaining(deadline)
    original_binding = original["object_compiler"]
    destination = native / "installed-word64-manifest.json"
    config = {"schema": "hepta.runtime.installed-word64-wrapper-prepare.v1", "mode": "worker",
        "installed_root": str(installed_root), "native_root": str(native), "cwd": str(cwd),
        "observation_root": str(observations), "installed_files": installed_files,
        "native_files": entry.inventory(native),
        "forbidden_source_roots": [str(path) for path in forbidden_source_roots],
        "bundle": original_binding["native_helpers_path"],
        "bundle_sha256": original_binding["native_helpers_identity"]["sha256"],
        "state_root": str(state_root), "artifact_root": str(artifact_root),
        "object_compiler": original_binding, "destination": str(destination)}
    launcher = metadata_launcher(output / "prepare-installed-wrapper", config, python)
    from tools import hia_selfhost_process_owner as owner
    base.require(Path(owner.__file__).resolve(strict=True) == hepta / "tools/hia_selfhost_process_owner.py"
        and base.capture(Path(owner.__file__))[1]["sha256"]
            == sources["files"]["tools/hia_selfhost_process_owner.py"]["sha256"],
        "word64 preparation must retain the original exact source process owner")
    m3.remaining(deadline)
    seconds = deadline - time.monotonic()
    base.require(0 < seconds <= 120, "word64 metadata owner cannot renew the original preparation budget")
    process = owner.run_owned([launcher["path"]], cwd=cwd, env=dict(environment),
        stdout_path=output / "wrapper.stdout.json", stderr_path=output / "wrapper.stderr.log",
        receipt_path=output / "wrapper.owner.json", qualification_seconds=seconds, cleanup_seconds=3)
    base.require(process.get("status") == "OWNED_PROCESS_COMPLETED"
        and type(process.get("qualification_seconds")) in (int, float)
        and process["qualification_seconds"] == seconds
        and type(process.get("cleanup_seconds")) is int and process["cleanup_seconds"] == 3
        and process.get("exit_observed_before_deadline") is True
        and process.get("timed_out") is False
        and type(process.get("returncode")) is int and process["returncode"] == 0
        and process.get("cleanup", {}).get("complete") is True,
        "original installed metadata owner did not complete")
    owner_originals = metadata_owner_originals(process, output, launcher, cwd, environment, seconds,
        sources["files"]["tools/hia_selfhost_process_owner.py"]["sha256"])
    m3.remaining(deadline)
    raw = base.capture(output / "wrapper.stdout.json", maximum=8 << 20)[0]
    base.require(base.capture(output / "wrapper.stderr.log", maximum=8 << 20)[0] == b"",
        "installed metadata preparation wrote an unexpected error stream")
    returned = base.document(raw)
    base.require(returned.get("schema") == "hepta.runtime.installed-word64-wrapper-preparation.v1"
        and returned.get("status") == "PREPARED_NOT_QUALIFIED" and returned.get("profile") == PROFILE
        and same(returned.get("original_m3"), original_binding)
        and returned.get("native_root") == str(native)
        and same(returned.get("native_files"), entry.inventory(native))
        and returned.get("source_checkout_imports") == 0
        and all(returned.get(name) is False for name in (
            "generated_target_execution", "installed_MCP_verified",
            "original_M3_qualification_transferred", "default_selected")),
        "word64 metadata child returned another selection or qualification")
    wrapper = returned["wrapper"]
    wrapper_raw, wrapper_pin = m3.capture_copy(destination, maximum=m3.MANIFEST_LIMIT)
    base.require(wrapper.get("schema") == WRAPPER_SCHEMA and wrapper.get("profile") == PROFILE
        and wrapper.get("status") == "INSTALLED_WRAPPER_BYTES_ADMITTED_NOT_QUALIFIED"
        and wrapper.get("manifest_path") == str(destination)
        and wrapper.get("manifest_sha256") == wrapper_pin["sha256"]
        and wrapper.get("identity", {}).get("schema") == IDENTITY_SCHEMA
        and wrapper["identity"].get("wrapper_sha256") == wrapper_pin["sha256"]
        and wrapper["identity"].get("wrapper_path") == str(destination)
        and all(wrapper.get(name) is False for name in (
            "default_selected", "installed_MCP_verified", "generated_target_execution")),
        "installed metadata child omitted its actual wrapper identity")
    observation_paths = sorted(observations.glob("word64-prepare-*.json"))
    base.require(len(observation_paths) == 1,
        "one original installed metadata observation is required")
    observation_raw, observation_pin = base.capture(observation_paths[0], maximum=8 << 20)
    observation = base.document(observation_raw)
    base.require(observation.get("schema") == "hepta.runtime.installed-word64-wrapper-owner-observation.v1"
        and type(observation.get("pid")) is int
        and observation["pid"] == process.get("qualification_pid")
        and observation.get("argv") == [launcher["path"]]
        and observation.get("cwd") == str(cwd)
        and same(observation.get("result"), returned) and observation.get("error") is None
        and observation.get("configuration_sha256") == base.sha256(base.canonical(launcher["configuration"]))
        and same(observation.get("entry"), {"path": launcher["path"], "identity": launcher["identity"]})
        and same(observation.get("hepta_origins"), returned.get("hepta_origins"))
        and observation.get("metadata_only") is True,
        "installed metadata result does not join its actual original child and entry")
    document = base.document(wrapper_raw)
    base.require(document.get("schema") == WRAPPER_SCHEMA and document.get("profile") == PROFILE
        and document.get("original_m3") == {
            "path": "m3/native/installed-m3-manifest.json",
            "sha256": original_binding["manifest_identity"]["sha256"]},
        "word64 wrapper changed the relative original M3 selection")
    after = base.source_snapshot(hepta, sources["commit"])
    base.require(same(before, after) and same(entry.inventory(installed_root), installed_files)
        and same(base.capture(Path(launcher["path"]))[1], launcher["identity"]),
        "word64 preparation changed its source, wheel or installed metadata launcher")
    binding = {"profile": PROFILE, "manifest_path": str(destination),
        "manifest_identity": wrapper_pin, "original_m3": original_binding,
        "installed_identity": wrapper["identity"]}
    report = {"schema": SCHEMA, "status": "PREPARED_NOT_QUALIFIED", "profile": PROFILE,
        "object_compiler": binding, "native_root": str(native), "native_files": returned["native_files"],
        "original_preparation": original, "metadata_launcher": launcher, "metadata_owner": process,
        "metadata_owner_originals": owner_originals,
        "metadata_original_stdout_sha256": base.sha256(raw), "metadata_result": returned,
        "metadata_observation": {"path": str(observation_paths[0]), "identity": observation_pin},
        "source": copy.deepcopy(original["source"]), "available": False, "default_selected": False,
        "installed_MCP_verified": False, "original_M3_qualification_transferred": False,
        "generated_target_execution": False, "whole_worker_native": False, "production_activated": False}
    m3.remaining(deadline)
    base.write_json(output / "runtime-preparation.json", report)
    base.require(same(base.document(base.capture(output / "runtime-preparation.json", maximum=8 << 20)[0]), report)
        and same(entry.inventory(native), returned["native_files"]),
        "word64 preparation report or native inventory changed before return")
    m3.remaining(deadline)
    return report
