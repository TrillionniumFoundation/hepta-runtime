"""Create declared Native Read live inputs from independently pinned components.

No journal, owner, lease or Worker is created by this source-only author.
"""
from __future__ import annotations
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import stat
import struct
import sys
import time
import traceback
from live_policy_relation import policy_relation
import declared_live_input_contract as contract
from live_input_common import (Capture, absolute, decode, digest, load_module,
    open_path, pin, require, source_snapshot, stamp, wire, write_new)

MODULES = (
    "hepta.hia_loaded_source", "hepta.hia_native_admission_io", "hepta.hia_json_preflight_native",
    "hepta.hia_installed_release_ledger_protocol", "hepta.hia_installed_release_ledger_native",
    "hepta.hia_installed_release_journal", "hepta.hia_native_read_release_subject",
    "hepta.hia_native_read_release_journal", "hepta.hia_native_read_release_helper_ops",
)
LIMITS = {"native_process_seconds": 3, "wall_seconds": 20, "cleanup_seconds": 3,
    "CPU_seconds": 10, "address_bytes": 2 << 30, "stack_bytes": 8 << 20, "core_bytes": 0,
    "file_bytes": 67112960, "output_bytes": 8 << 20, "stderr_bytes": 1 << 16,
    "request_bytes": 512 << 10, "nofile": "inherit-and-check"}
PROFILE = contract.PROFILE
CORE = contract.CORE
CORE_FILES = contract.CORE_FILES
CORE_BYTES = contract.CORE_BYTES
RUNTIME_CHECKER_SOURCE = contract.RUNTIME
RUNTIME_CHECKER_PINS = contract.CHECKER_PINS


def pin_from(row):
    return {key: row[key] for key in ("bytes", "sha256")}


def source_row(capture):
    return {"path": capture.path, "sha256": digest(capture.raw)}


def closed_authority(value):
    require(type(value) is dict and set(value) == {"host", "ssh_target", "remote_state_dir",
        "execution_mode", "controller_state_dir", "worker_state_root"}, "closed authority required")
    require(value["host"] == "native-read-ai395" and value["ssh_target"] == "ai395"
            and value["execution_mode"] == "operator", "explicit existing SSH authority differs")
    for name in ("remote_state_dir", "controller_state_dir", "worker_state_root"):
        absolute(value[name])
    return value


def construct_subject(reports, components, identity, capsule, collection, installed_root, file_rows,
                      domain_raw, expected_domain_sha256):
    domain = contract.validate_declaration(domain_raw, expected_domain_sha256)
    native_identity = decode(identity.raw)
    installation = decode(reports["installation"].raw)
    require(collection.raw[:8] == b"HIASET01", "original set format differs")
    version, volumes, count, extent, total, _, reserved = struct.unpack_from("<7Q", collection.raw, 8)
    require((version, volumes, count, total, reserved) == (1, 1, 27, len(collection.raw), 0),
            "original set header differs")
    inventory = {"files": file_rows, "directories": [{"path": "", "mode": 0o500}]}
    source = {name: native_identity["backend"][name] for name in ("core", "core_snapshot", "source_profiles")}
    source.update(retained_b3=native_identity["backend"]["retained_B3"], catalog=installation["catalog"])
    table = {row["path"]: row for row in file_rows}
    return {"schema": "hepta.hia.worker-release-subject.v2", "profile": PROFILE,
        "selection_kind": contract.SELECTION, "implementation": "native-hia-read",
        "target": "linux-x86_64-lp64", "source": source,
        "collection": {"format": "HIASET01", **pin(collection.raw), "volumes": volumes,
            "members": count, "manifest_bytes": extent, "manifest_sha256": digest(collection.raw[:extent])},
        "installation": {"root": installed_root, "inventory": inventory,
            "inventory_sha256": digest(wire(inventory)), "launcher": table["hia-agent-read-launcher"]},
        "roles": [{"ordinal": index+1, "name": name, **pin_from(table[name])}
                  for index, name in enumerate(native_identity["helpers"]["logical_roles"])],
        "capsule": capsule.row(), "native_identity": identity.row(), "identity": native_identity["bindings"],
        "capsule_authority": native_identity["helpers"]["capsule_authority"],
        "launcher_platform": native_identity["helpers"]["launcher_platform"],
        "evidence": {name: {"schema": decode(value.raw)["schema"],
            "producer": components[name]["producer"], "report": value.row()}
            for name, value in reports.items()}, "limits": LIMITS,
        "evidence_domain": {"bytes": len(domain_raw), "sha256": expected_domain_sha256,
                            "declaration": domain}}


def make_configuration(output, payload, subject, helper, modules, policy_image, core_policy, immutable,
                       domain_capture):
    selected = output/"selection"
    subject_raw = wire(subject)
    authority = closed_authority(payload["authority"])
    require(authority["worker_state_root"] == str(output/"seed"/"state")
            and authority["remote_state_dir"] == str(output/"remote-state"), "private live roots differ")
    ledger = {"schema": "hepta.hia.installed-release-ledger-helper-config.v3",
        "evidence_domain": source_row(domain_capture),
        "subject": {"path": str(selected/"subject.json"), "sha256": digest(subject_raw)},
        "policy_image": source_row(policy_image), "policy_source": source_row(core_policy),
        "helper": source_row(helper), "authority_sha256": digest(wire(authority, False)),
        "journal_root": str(output/"journal"),
        "modules": {name: source_row(value) for name, value in modules.items()}}
    profile = {"schema": "hepta.hia.native-read-operator-profile.v2", "implementation": "native-hia-read",
        "host": authority["host"], "state_root": authority["worker_state_root"], "artifact_roots": [],
        "selection": {"profile": PROFILE, "subject": ledger["subject"],
            "ledger": {"path": str(selected/"ledger.json"), "sha256": digest(wire(ledger))},
            "evidence_domain": source_row(domain_capture)},
        "identity": subject["identity"], "limits": LIMITS}
    read_roots = sorted({str(Path(value.path).parent) for value in immutable}
                        | {str(output), payload["helper_core"]["root"], subject["installation"]["root"]})
    runtime_config = {"state_dir": authority["controller_state_dir"],
        "controller_workspace_roots": [str(Path(authority["controller_state_dir"]).parent)],
        "hosts": {authority["host"]: {"execution_mode": "operator", "ssh_target": authority["ssh_target"],
            "platform": "linux", "remote_state_dir": authority["remote_state_dir"],
            "allow_execute": True, "allow_write": True, "allow_job_network": True,
            "allow_detached_fallback": False, "allowed_read_path_prefixes": read_roots,
            "allowed_write_path_prefixes": [str(output)]}}, "hia_native_read": profile}
    return subject_raw, ledger, profile, runtime_config, authority


def validate_plan_source(payload):
    return contract.validate_plan_source(payload)


def validate_component_selection(components, domain):
    return contract.validate_component_selection(components, domain)


def validate_business_source(subject, reports, components, domain):
    return contract.validate_business_source(subject, reports, components, domain)


def author(payload):
    validate_plan_source(payload)
    os.umask(0o077)
    output = Path(absolute(payload["output"]))
    require(not output.exists(), "new output required; retain every prior attempt")
    output.mkdir(mode=0o700)
    evidence = output/"evidence"; evidence.mkdir(mode=0o700)
    selected = output/"selection"; selected.mkdir(mode=0o700)
    started = time.monotonic_ns()
    deadline = time.monotonic() + 20
    report = {"schema": "hepta.hia.native-read-declared-live-input-author.v1", "passed": False,
        "helper_core": CORE, "phase": "capturing", "cleanup_errors": [], "source_after": False,
        "native_worker_executed": False, "journal_initialized": False, "lease_acquired": False,
        "live_read_qualified": False, "live_release_qualified": False, "manager_success_qualified": False,
        "whole_worker_release_qualified": False}
    primary = None; before = None; root_fd = None; captures = []
    with ExitStack() as stack:
        def capture(row, maximum=1 << 20, mode=None):
            value = stack.enter_context(Capture(row["path"], pin_from(row), deadline, maximum=maximum, mode=mode))
            captures.append(value)
            return value
        try:
            domain_capture = capture(payload["evidence_domain"], 65536)
            expected_domain_sha256 = payload["evidence_domain"]["sha256"]
            domain = contract.validate_declaration(domain_capture.raw, expected_domain_sha256)
            validate_component_selection(payload["components"], domain)
            rows_input = capture(payload["helper_core"]["rows"], 2 << 20)
            rows = decode(rows_input.raw)
            core_root = Path(absolute(payload["helper_core"]["root"]))
            before = source_snapshot(core_root, rows, CORE["tree"], deadline)
            require(len(before) == CORE_FILES and sum(row["bytes"] for row in before) == CORE_BYTES,
                    "complete helper source count differs")
            lookup = {row["path"]: row for row in before}
            report["source_before"] = write_new(evidence/"SOURCE_BEFORE.json", wire(before), 0o600)
            def core_file(path):
                return capture({"path": str(core_root/path), **pin_from(lookup[path])})
            helper = core_file("tools/hia_native_read_release_ledger_helper.py")
            modules = {name: core_file(name.replace(".", "/")+".py") for name in MODULES}
            core_policy = core_file("examples/hia_bootstrap/installed_release_ledger.hepta")
            runner = core_file("tools/hia_selfhost_child.py")
            compiler = capture(payload["retained_b3"])
            policy = {name: capture(row, 2 << 20) for name, row in payload["policy"].items()}
            report["policy_relation"] = policy_relation(policy, core_policy, compiler, runner)
            reports = {name: capture(row["report"], 4 << 20) for name, row in payload["components"].items()}
            require(set(reports) == {"installation", "capsule", "ordinary_read"}, "three original reports required")
            identity = capture(payload["native_identity"], 65536)
            capsule = capture(payload["capsule"])
            collection = capture(payload["collection"], 64 << 20)
            installed_root = absolute(decode(reports["installation"].raw)["installed_root"])
            require(installed_root == payload["installed_root"], "original installation root differs")
            root_fd = open_path(installed_root, directory=True)
            root_identity = stamp(os.fstat(root_fd))
            require(root_identity[2] == os.geteuid() and stat.S_IMODE(root_identity[4]) == 0o500,
                    "actual installed directory custody differs")
            physical = decode(identity.raw)["helpers"]["physical_files"]
            require(len(physical) == 27 and set(os.listdir(root_fd)) == set(physical), "installed closure differs")
            members = {}; file_rows = []
            for name, row in sorted(physical.items()):
                require("/" not in name and name not in ("", ".", ".."), "flat installed name required")
                value = capture({"path": installed_root+"/"+name, **pin_from(row)}, 8 << 20, int(row["mode"], 8))
                members[name] = value.raw
                file_rows.append({"path": name, **pin(value.raw), "mode": int(row["mode"], 8),
                                  "kind": row["kind"], "component": row["component"]})
            subject = construct_subject(reports, payload["components"], identity, capsule,
                                        collection, installed_root, file_rows,
                                        domain_capture.raw, expected_domain_sha256)
            validate_business_source(subject, reports, payload["components"], domain)
            checkers = {name: capture(row) for name, row in payload["runtime_checkers"].items()}
            require(set(checkers) == {"legacy", "evidence", "entry"},
                    "three frozen data-checker sources required")
            require(payload["runtime_checker_source"] == RUNTIME_CHECKER_SOURCE
                    and {name: pin(value.raw) for name, value in checkers.items()} == RUNTIME_CHECKER_PINS,
                    "complete frozen data-checker bytes differ")
            namespace = load_module("_native_live_entry_sources", checkers["legacy"])
            for name in ("evidence", "entry"):
                value = checkers[name]
                exec(compile(value.raw, value.path, "exec", dont_inherit=True, optimize=0), namespace.__dict__)
                value.check()
            evidence_check = namespace.check_native_read_component_evidence_in_domain(
                subject, {name: value.raw for name, value in reports.items()},
                domain_capture.raw, expected_domain_sha256)
            inventory = namespace._nre_materials(subject, members, identity.raw, capsule.raw)
            require(inventory == {"files": [{key: row[key] for key in ("path", "bytes", "mode", "sha256")}
                for row in file_rows], "directories": [{"path": "", "mode": 0o500}]},
                "original entry inventory projection differs")
            subject_raw, ledger, profile, runtime_config, authority = make_configuration(
                output, payload, subject, helper, modules, policy["installed-release-ledger.image.bin"],
                core_policy, captures, domain_capture)
            source_validator = load_module("_native_live_subject_source",
                modules["hepta.hia_native_read_release_subject"])
            require(source_validator.validate_subject_in_domain(
                subject_raw, domain_capture.raw, expected_domain_sha256) == subject,
                    "Core declared source contract differs")
            entry = namespace._nre_entry_in_domain(subject, digest(subject_raw), profile,
                domain_capture.raw, expected_domain_sha256)
            author_sources = {name: capture(row) for name, row in payload["author_sources"].items()}
            require(set(author_sources) == contract.AUTHOR_FILES
                and author_sources["author_live_inputs.py"].path == str(Path(__file__).absolute())
                and author_sources["live_input_common.py"].path == sys.modules["live_input_common"].__file__
                and author_sources["live_policy_relation.py"].path == sys.modules["live_policy_relation"].__file__
                and author_sources["declared_live_input_contract.py"].path == contract.__file__,
                "complete live author source origins differ")
            report.update(phase="validated-data-only", evidence_check=evidence_check,
                original_inputs={name: value.row() for name, value in reports.items()},
                collection=collection.row(), capsule=capsule.row(), native_identity=identity.row(),
                installed_root=installed_root, installed_root_identity=root_identity,
                installed_files=file_rows, business_source=subject["source"],
                helper_modules={name: value.row() for name, value in modules.items()},
                runtime_checkers={name: value.row() for name, value in checkers.items()},
                runtime_checker_source=RUNTIME_CHECKER_SOURCE,
                independent_evidence_domain=domain_capture.row(),
                declared_source=domain,
                declared_ledger_config_schema="hepta.hia.installed-release-ledger-helper-config.v3",
                author_sources={name: value.row() for name, value in author_sources.items()},
                authority=authority, authority_sha256=digest(wire(authority, False)),
                original_deadline_seconds=20, new_native_target_entries=0)
            outputs = {"subject.json": subject_raw, "ledger.json": wire(ledger),
                "profile.json": wire(profile, False), "entry.json": wire(entry, False),
                "runtime-config.json": wire(runtime_config)}
            report["selection"] = {name: write_new(selected/name, raw) for name, raw in outputs.items()}
        except BaseException as error:
            primary = error
            report["failure"] = {"type": type(error).__name__, "message": str(error),
                                 "traceback": traceback.format_exc()}
        finally:
            def cleanup(label, action):
                try:
                    return action()
                except BaseException as error:
                    report["cleanup_errors"].append({"phase": label, "type": type(error).__name__,
                                                     "message": str(error)})
                    if primary is not None:
                        primary.add_note(label + ": " + repr(error))
                    return None
            if before is not None:
                def check_source_after():
                    after = source_snapshot(core_root, rows, CORE["tree"], deadline)
                    require(after == before, "complete helper source changed")
                    report["source_after_manifest"] = write_new(evidence/"SOURCE_AFTER.json", wire(after), 0o600)
                    report["source_after"] = True
                cleanup("complete-source-after", check_source_after)
            for index, value in enumerate(captures):
                cleanup("captured-input-after-" + str(index), value.check)
            if root_fd is not None:
                def check_root():
                    require(stamp(os.fstat(root_fd)) == root_identity
                            and set(os.listdir(root_fd)) == set(physical), "held installed directory changed")
                    fresh = open_path(installed_root, directory=True)
                    try:
                        require(stamp(os.fstat(fresh)) == root_identity,
                                "original installed directory was replaced")
                    finally:
                        os.close(fresh)
                cleanup("installed-root-after", check_root)
                cleanup("installed-root-close", lambda: os.close(root_fd))
            for index, value in enumerate(captures):
                cleanup("captured-input-close-" + str(index), value.close)
            report["elapsed_ns"] = time.monotonic_ns() - started
            report["passed"] = primary is None and report["source_after"] and not report["cleanup_errors"]
            report["phase"] = "SOURCE_INPUTS_PREPARED" if report["passed"] else "FAILED"
            try:
                write_new(output/"AUTHOR.json", wire(report), 0o600)
            except BaseException as error:
                report["passed"] = False
                if primary is None:
                    primary = error
                else:
                    primary.add_note("author report publication: " + repr(error))
        if primary is not None:
            raise primary
        require(report["passed"], "source/input author cleanup failed")
        return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--plan-bytes", required=True, type=int)
    args = parser.parse_args()
    with Capture(args.plan, {"bytes": args.plan_bytes, "sha256": args.plan_sha256},
                 time.monotonic() + 30, maximum=2 << 20) as plan:
        result = author(decode(plan.raw))
        plan.check()
    print(wire({"passed": result["passed"], "phase": result["phase"],
                "selection": result["selection"], "native_worker_executed": False}).decode(), end="")


if __name__ == "__main__":
    main()
