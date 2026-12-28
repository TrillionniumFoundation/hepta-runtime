#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prepare one private installed-release ledger from supplied real inputs.

This command runs on the Linux Worker host. It never creates a Worker subject,
copies an installation, changes its pins, dispatches a Worker, or releases a
lease. The subject and native policy must already exist with explicit digests.
"""
from __future__ import annotations

import argparse
import copy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import traceback


def sibling(name):
    path = Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


gate = sibling("hia_cross_host_lifecycle")
require, wire, write_new = gate.require, gate.wire, gate.write_new
MODULES = ("hia_loaded_source", "hia_native_admission_io", "hia_json_preflight_native",
           "hia_installed_release_ledger_protocol", "hia_installed_release_ledger_native",
           "hia_installed_release_journal", "hia_installed_release_helper_ops")
SELECTION_FIELDS = {"worker_release_manifest", "worker_release_sha256",
                    "worker_release_ledger_config", "worker_release_ledger_sha256"}
OVERRIDE_FIELDS = {"worker_sha256", "backend_sha256", "catalog_sha256",
                   "native_helpers_sha256", "python_executable", "native_helpers_manifest"}


def authority(config):
    worker = config["hia_worker"]
    host = config["hosts"][worker["host"]]
    return {"host": worker["host"], "ssh_target": host["ssh_target"],
            "remote_state_dir": host["remote_state_dir"], "execution_mode": host["execution_mode"],
            "controller_state_dir": config["state_dir"], "worker_state_root": worker["state_root"]}


def ordinary(path, limit, expected=None):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical existing source required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid in (0, os.geteuid()) and not before.st_mode & 0o022
                and 0 < before.st_size <= limit, "bounded ordinary immutable input required")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    stamp = lambda value: (value.st_dev, value.st_ino, value.st_uid, value.st_gid,
        value.st_mode, value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
    require(len(raw) == before.st_size and stamp(before) == stamp(after) == stamp(path.lstat()),
            "input changed during capture")
    digest = sha256(raw).hexdigest()
    if expected is not None:
        require(re.fullmatch(r"[0-9a-f]{64}", expected) and digest == expected, "explicit input pin differs")
    return raw, {"path": str(path), "sha256": digest}


def parse_subject(raw, expected, worker):
    subject = json.loads(raw)
    require(sha256(raw).hexdigest() == expected and wire(subject) + b"\n" == raw,
            "complete canonical subject bytes required")
    require(subject.get("schema") == "hepta.hia.worker-release-subject.v1"
            and subject.get("profile") == "linux-x86_64-native-worker-operator-snapshot-v1"
            and subject.get("selection_kind") == "operator-pinned-manifest-v1",
            "supplied subject is not the installed native Worker profile")
    collection, installed = subject["collection"], subject["worker"]
    require(all(type(collection.get(key)) is int for key in ("bytes", "volumes", "members"))
            and collection["format"] == "HIASET01" and 64 <= collection["bytes"] <= 512 << 20
            and 1 <= collection["volumes"] <= 4
            and collection["volumes"] <= collection["members"] <= 400
            and collection["members"] <= collection["volumes"] * 384,
            "real collection exceeds the Runtime total or legacy-volume admission bounds")
    inventory = installed["inventory"]
    require(0 < len(inventory["files"]) <= 768 and 0 < len(inventory["directories"]) <= 768
            and sha256(wire(inventory) + b"\n").hexdigest() == installed["inventory_sha256"],
            "complete real installation inventory differs or exceeds the existing bound")
    overrides = subject["profile_overrides"]
    require(set(overrides) == OVERRIDE_FIELDS and subject["artifact_roots"] == worker["artifact_roots"]
            and subject["identity"]["catalog_sha256"] == worker["catalog_sha256"]
            and all(overrides[name] == value for name, value in subject["identity"].items())
            and overrides["python_executable"] == installed["installation_root"] + "/hia-agent-worker"
            and overrides["native_helpers_manifest"] == installed["installation_root"] + "/worker.json",
            "installed subject changes the configured roots/catalog or its own identity")
    return subject


def inside(path, roots):
    return any(Path(path).is_relative_to(Path(root)) for root in roots)


def prepare(args):
    require(sys.platform == "linux" and os.uname().machine == "x86_64"
            and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "run on the Worker host with Python -I -S -B")
    output, source = args.output.absolute(), args.helper_source.absolute()
    journal = args.journal_root.absolute()
    require(output.resolve(strict=False) == output and output.parent.is_dir() and not output.exists()
            and journal.resolve(strict=False) == journal and journal.parent.is_dir() and not journal.exists(),
            "fresh ordinary output and original journal are required; never retry an uncertain preparation")
    config_raw, _ = ordinary(args.base_config.absolute(), 1 << 20)
    config = json.loads(config_raw)
    worker = config["hia_worker"]
    require(set(config["hosts"]) == {worker["host"]}, "one private Worker authority required")
    host = config["hosts"][worker["host"]]
    require(host["execution_mode"] == "operator" and host["platform"] == "linux"
            and host["allow_execute"] is True and host["allow_write"] is True,
            "existing private Linux operator authority required")
    original_authority = authority(config)
    subject_raw, subject_pin = ordinary(args.subject.absolute(), 1 << 20, args.subject_sha256)
    subject = parse_subject(subject_raw, args.subject_sha256, worker)
    require(not inside(journal, [subject["worker"]["installation_root"], worker["state_root"]])
            and not inside(subject["worker"]["installation_root"], [journal])
            and not inside(worker["state_root"], [journal])
            and inside(journal, host["allowed_write_path_prefixes"]),
            "journal must be disjoint from installation and Worker state, within private write authority")
    require(gate.git(source, "rev-parse", "HEAD").decode().strip() == args.helper_revision
            and not gate.git(source, "status", "--porcelain", "--untracked-files=no"),
            "helper source must be the exact clean selected commit")
    sources = {}
    for name in ["tools/hia_installed_release_ledger_helper.py",
                 "examples/hia_bootstrap/installed_release_ledger.hepta",
                 *["hepta/" + name + ".py" for name in MODULES]]:
        raw, pin = ordinary(source / name, 1 << 20)
        require(raw == gate.git(source, "show", args.helper_revision + ":" + name),
                "helper byte closure differs from the selected Git source")
        sources[name] = pin
    _, image = ordinary(args.policy_image.absolute(), 1 << 20, args.policy_image_sha256)
    helper = {"schema": "hepta.hia.installed-release-ledger-helper-config.v1",
        "subject": subject_pin, "policy_image": image,
        "policy_source": sources["examples/hia_bootstrap/installed_release_ledger.hepta"],
        "helper": sources["tools/hia_installed_release_ledger_helper.py"],
        "authority_sha256": sha256(wire(original_authority)).hexdigest(), "journal_root": str(journal),
        "modules": {"hepta." + name: sources["hepta/" + name + ".py"] for name in MODULES}}
    paths = [row["path"] for row in [helper["subject"], helper["policy_image"], helper["policy_source"],
                                    helper["helper"], *helper["modules"].values()]]
    require(len(set(paths)) == len(paths) and all(inside(path, host["allowed_read_path_prefixes"])
            and not inside(path, [journal, worker["state_root"]]) for path in paths)
            and inside(output, host["allowed_read_path_prefixes"])
            and inside(output, host["allowed_write_path_prefixes"])
            and not inside(output, [journal, worker["state_root"], subject["worker"]["installation_root"]]),
            "immutable helper closure overlaps mutable state or is outside operator read authority")
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.selected-release-preparation.v1", "status": "STARTED",
        "helper_source_revision": args.helper_revision, "authority": original_authority,
        "subject_sha256": args.subject_sha256, "configuration": helper,
        "worker_dispatched": False, "subject_created": False, "worker_lifecycle_qualified": False}
    try:
        helper_raw = wire(helper) + b"\n"
        write_new(output / "ledger-config.json", helper_raw)
        worker.update(subject["profile_overrides"], worker_release_manifest=str(args.subject.absolute()),
            worker_release_sha256=args.subject_sha256,
            worker_release_ledger_config=str(output / "ledger-config.json"),
            worker_release_ledger_sha256=sha256(helper_raw).hexdigest())
        require(authority(config) == original_authority, "selection changed the operator authority")
        write_new(output / "runtime-config.json", wire(config) + b"\n")
        command = [sys.executable, "-I", "-S", "-B", helper["helper"]["path"], "--config",
            str(output / "ledger-config.json"), "--config-sha256", sha256(helper_raw).hexdigest(),
            "--initialize-offline"]
        report["initialization_argv"] = command
        process = subprocess.run(command, input=b"", capture_output=True, timeout=20, cwd=output)
        write_new(output / "initialize.stdout", process.stdout)
        write_new(output / "initialize.stderr", process.stderr)
        report["initialization_exit_code"] = process.returncode
        require(process.returncode == 0 and not process.stderr, "native journal initialization failed")
        observed = json.loads(process.stdout)
        report["initialization"] = observed
        require(observed["schema"] == "hepta.hia.installed-release-ledger-helper-result.v1"
                and observed["operation"] == "initialize_offline" and observed["status"] == "INITIALIZED"
                and observed["subject_sha256"] == args.subject_sha256 and observed["sequence"] == 1
                and observed["authority_sha256"] == helper["authority_sha256"]
                and observed["config_sha256"] == sha256(helper_raw).hexdigest()
                and observed["collection_sha256"] == subject["collection"]["sha256"]
                and observed["worker_inventory_sha256"] == subject["worker"]["inventory_sha256"]
                and all(observed[key + "_sha256"] == helper[key]["sha256"]
                        for key in ("helper", "policy_image", "policy_source"))
                and observed["module_sha256"] == {name: row["sha256"] for name, row in helper["modules"].items()}
                and observed["retained_lease"] is None and observed["native_policy"] is True
                and observed["captured_sources_rechecked"] is True
                and observed["pending_intent"] is False and observed["recovered_original_update"] is False
                and observed["process_launch_authorized"] is False
                and observed["installed_release_deletion_authorized"] is False,
                "initialization did not retain its exact empty native journal")
        report["status"] = "INITIALIZED_NOT_WORKER_QUALIFIED"
    except BaseException as error:
        report.update(status="INCOMPLETE", error_type=type(error).__name__, error=str(error),
                      traceback=traceback.format_exc())
        raise
    finally:
        write_new(output / "preparation.json", wire(report) + b"\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("base-config", "subject", "helper-source", "policy-image", "output", "journal-root"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("subject-sha256", "helper-revision", "policy-image-sha256"):
        parser.add_argument("--" + name, required=True)
    report = prepare(parser.parse_args())
    print(json.dumps({"status": report["status"], "subject_sha256": report["subject_sha256"]}))


if __name__ == "__main__":
    main()
