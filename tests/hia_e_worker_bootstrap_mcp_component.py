#!/usr/bin/env python3
"""Run real MCP against a normally rebound, private bootstrap component.

This explicit mixed-source component has its own state and artifact roots.

This observer cannot qualify the parent installation. It retains the strict
original receipt refusal and executes the unchanged product's component
observers with a new request namespace. It never changes the original installation, receipt, state, or business key.
A separately pinned, normally packed service may be selected explicitly for
candidate diagnosis; its authority never becomes the failed installed parent.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import time
import traceback

PARENT_SCHEMA = "hepta.runtime.current-native-installed-consumer.v1"
SCHEMA = "hepta.runtime.current-native-failed-parent-component.v1"
COMPONENT_SUCCESS = "MIXED_NATIVE_MCP_COMPONENT_PASS_PARENT_HOLD"
RECEIPT_ERROR = "ordinary native installation did not publish a bound success receipt"
AUDIT_TOOLS = {"request_history", "request_archive", "usage_stats"}
HOST = "public_native"
CANDIDATE_SCHEMA = "hepta.runtime.current-native-failed-parent-bootstrap-mcp-component.v1"
SERVICE_ROLES = {
    "bootstrap", "setup", "stream", "dispatch", "transport", "response",
    "scheduler", "files", "state", "audit_transport", "session", "reply",
    "canonical", "config", "admission", "catalog", "input_schema",
    "controller_json", "output_schema", "sdk_request", "json", "sha", "bridge", "audit",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}


def read_json(raw):
    def fields(pairs):
        value = {}
        for name, item in pairs:
            require(name not in value, "duplicate JSON field: " + name)
            value[name] = item
        return value

    def constant(value):
        raise ValueError("nonfinite JSON value: " + value)

    return json.loads(raw, object_pairs_hook=fields, parse_constant=constant)


def ordinary(path, limit=16 << 20):
    """Pin ordinary caller-owned inputs before importing product observers."""
    path = Path(path)
    require(path.is_absolute() and path.parent.resolve(strict=True) == path.parent,
            "noncanonical input parent")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid in {0, os.geteuid()}
                and before.st_mode & 0o022 == 0
                and 0 <= before.st_size <= limit, "unsafe component input")
        chunks = []
        remaining = before.st_size
        while remaining:
            raw = os.read(fd, min(remaining, 65536))
            require(raw, "short component input")
            chunks.append(raw)
            remaining -= len(raw)
        after = os.fstat(fd)
        stable = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid",
                  "st_gid", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(not os.read(fd, 1)
                and all(getattr(after, field) == getattr(before, field) for field in stable),
                "component input changed while reading")
        return b"".join(chunks)
    finally:
        os.close(fd)


def pinned(path, expected):
    require(type(expected) is str and re.fullmatch(r"[0-9a-f]{64}", expected),
            "input identity must be a complete SHA256")
    raw = ordinary(path)
    require(digest(raw) == expected, "input SHA256 differs: " + str(path))
    return raw


TERMINAL_READER_SOURCE = "2de659c36f5e2fdec6713fe14f32c2ce2037286f"
TERMINAL_READER_SHA256 = "d6a41d9999258e4717fba1f4a5a553d74dc596e572904ac2226876ce7bbbfe92"


def load_terminal_reader(path):
    """Load the exact published shared verifier without changing product R6."""
    raw = pinned(path, TERMINAL_READER_SHA256)
    spec = importlib.util.spec_from_file_location("component_terminal_reader", path)
    module = importlib.util.module_from_spec(spec)
    # Execute only the bytes just captured and verified; do not reopen the path.
    exec(compile(raw, str(path), "exec"), module.__dict__)
    require(callable(getattr(module, "verify_native_terminal_observation", None)),
            "pinned terminal reader does not expose the required verifier")
    return module, raw


def validate_parent(parent, runtime_head, hepta_head):
    require(type(parent) is dict and parent.get("schema") == PARENT_SCHEMA
            and parent.get("status") == "HOLD", "parent must retain its failed qualification")
    sources = parent.get("sources", {})
    require(sources.get("runtime", {}).get("commit") == runtime_head
            and sources.get("hepta", {}).get("commit") == hepta_head,
            "parent belongs to another product source pair")
    require(parent.get("checks", {}).get(
        "both_public_builds_installs_and_full_source_rebuilds") is True,
        "both original public distribution gates are required before component diagnosis")
    error = parent.get("error", {})
    require(error.get("type") == "RuntimeError" and error.get("message") == RECEIPT_ERROR,
            "parent did not stop at the retained strict receipt refusal")
    require("worker_install_receipt" not in parent and "installed_binding" not in parent,
            "parent evidence was already advanced beyond the original refusal")
    physical = parent.get("distribution_inputs")
    require(type(physical) is list and len(physical) == 2,
            "parent lost either actual distribution input")
    for row in physical:
        require(type(row) is dict and type(row.get("package_sha256")) is str
                and re.fullmatch(r"[0-9a-f]{64}", row["package_sha256"])
                and type(row.get("members")) is dict,
                "parent distribution identity is incomplete")
    return physical[0]


def validate_seal(seal):
    """The caller pins the root observer's completed full-tree readback report."""
    require(type(seal) is dict
            and seal.get("schema") == "hepta.current-native-E-original-archive-readback.v2"
            and seal.get("status") == "PASS_COMPLETE_ORIGINAL_FAILURE_CUSTODY"
            and seal.get("original_parent_status") == "HOLD"
            and seal.get("all_original_metadata_unchanged") is True
            and seal.get("gzip_full_eof_and_crc") is True
            and seal.get("earlier_reader_failure_retained") is True
            and seal.get("original_tree_modified") is False,
            "parent full-tree seal did not finish successfully")
    return seal


def component_namespace(identifier, output, parent_sha256):
    require(type(identifier) is str
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}", identifier),
            "invalid component identity")
    # A second output cannot accidentally re-use a successful request namespace.
    suffix = digest((str(output) + "\0" + parent_sha256).encode())[:16]
    return "component-" + identifier + "-" + suffix


def validate_listing(listing, catalog):
    require(type(listing) is list and all(type(row) is dict for row in listing),
            "native tool listing is not complete")
    names = [row.get("name") for row in listing]
    require(all(type(name) is str for name in names) and len(names) == len(set(names)),
            "native tool listing has missing or duplicate names")
    expected = {row["name"] for row in catalog["tools"]}
    require(len(expected) == 11 and expected | AUDIT_TOOLS <= set(names),
            "current native service omitted HIA or metadata routes")
    return expected


def load_runtime(root, name, expected_head):
    require(re.fullmatch(r"[0-9a-f]{40}", expected_head) is not None,
            "product source identity must be a complete commit")
    actual = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), "rev-parse", "HEAD"],
        text=True).strip()
    require(actual == expected_head, "product Runtime checkout is not the frozen source")
    path = root / "tests" / name
    original = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), "show",
         expected_head + ":tests/" + name])
    require(ordinary(path) == original, "product observer source differs from Git")
    spec = importlib.util.spec_from_file_location("component_" + name[:-3], path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_candidate_packer(proof, original_service, candidate_raw, original_head, candidate_head):
    """Consume an externally SHA-pinned native-pack report, never an install receipt.

    This reader does not repeat the native packer run. Its report and executable
    are independently frozen CLI inputs; the original installation stays HOLD.
    """
    require(type(proof) is dict
            and proof.get("schema") == "hia-operator-initial-cwd-native-service-packer.v1"
            and proof.get("status") == "NATIVE_SERVICE_PACKER_COMPONENT_PASS_PARENT_HOLD"
            and proof.get("original_parent_status") == "HOLD"
            and proof.get("whole_installation_qualified") is False
            and proof.get("original_E_files_modified") is False
            and type(proof.get("model_requests")) is int and proof["model_requests"] == 0,
            "candidate packer evidence has the wrong authority or qualification scope")
    require(re.fullmatch(r"[0-9a-f]{40}", candidate_head) is not None
            and candidate_head != original_head
            and proof.get("candidate_source") == candidate_head
            and proof.get("original_source") == original_head,
            "candidate source identity is not independently bound")
    require(proof.get("original", {}).get("service") == original_service
            and proof.get("changed", {}).get("service") == pin(candidate_raw)
            and candidate_raw[:7] == bytes.fromhex("7f454c46020101"),
            "candidate or original service bytes differ from the native packer evidence")
    for field in ("original_pack_reproduces_actual_installed_service", "only_config_role_changed",
                  "packer_sealed_rx_memory_before_after_equal"):
        require(proof.get(field) is True, "candidate packer lacks complete source composition: " + field)
    for name in ("original", "changed"):
        require(proof[name].get("independent_complete_prefix_and_suffix_equal") is True,
                "native packer complete prefix/suffix check is missing")
    compiled = proof.get("native_compile", {})
    require(type(compiled.get("exit_code")) is int and compiled["exit_code"] == 0
            and compiled.get("timed_out") is False
            and type(compiled.get("work_budget_seconds")) is int and compiled["work_budget_seconds"] == 120
            and type(compiled.get("cleanup_budget_seconds")) is int and compiled["cleanup_budget_seconds"] == 3
            and compiled.get("stderr") == pin(b""),
            "candidate compiler failed or changed the original native budget")
    roles = proof.get("captured_original_roles", {})
    require(type(roles) is dict and set(roles) == SERVICE_ROLES,
            "candidate source composition omitted an original service role")
    for row in [*roles.values(), proof.get("changed_config_image"), proof.get("changed_source"),
                proof.get("packer")]:
        require(type(row) is dict and type(row.get("bytes")) is int and 0 < row["bytes"] <= 16 << 20
                and type(row.get("sha256")) is str and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]),
                "candidate source/image identity is incomplete")
    require(len(candidate_raw) == original_service["bytes"] - roles["config"]["bytes"]
            + proof["changed_config_image"]["bytes"],
            "candidate service extent includes an undeclared composition change")
    refusals = proof.get("refusals")
    require(type(refusals) is list and len(refusals) == 3
            and {row.get("case") for row in refusals if type(row) is dict}
            == {"truncated", "trailing", "wrong-magic"}
            and all(type(row.get("native_return")) is int and row["native_return"] == 4294967295
                    for row in refusals), "native packer malformed-input controls are incomplete")
    return proof


def prepared_component(raw, path, expected_hepta, expected_service):
    """Read every actual prepared role without inheriting installer qualification."""
    value=read_json(raw)
    require(value.get("schema")=="hepta.runtime.e-worker-bootstrap-mcp-preparation.v1"
            and value.get("status")=="PASS_COMPONENT_NATIVE_BINDING_PARENT_HOLD"
            and value.get("parent_status")=="HOLD"
            and value.get("product_source")==expected_hepta,
            "mixed component has no completed native binding dependency")
    claims=value.get("claims",{})
    require(all(claims.get(k) is False for k in
                ("original_E_qualified","same_package_qualified","original_E_modified"))
            and all(type(claims.get(k)) is int and claims[k]==0
                    for k in ("mcp_calls","worker_business_calls","model_requests")),
            "preparation made a different execution or qualification claim")
    fields={"normal_native_root_binding","native_full_capsule_check","normal_native_entry_pack",
            "normal_native_config_filter_builder","native_controller_install_and_receipt",
            "native_config_bind_and_receipt","all_controller_roles_match",
            "new_state_roots_still_absent","original_inputs_unchanged","invalid_config_authority_refused"}
    require(set(value.get("checks",{}))==fields
            and all(value["checks"][k] is True for k in fields),
            "mixed component lacks a complete original native gate")
    require(set(value.get("root_binding_refusals",[]))=={
        "role_hash","dossier","bootstrap_header","bootstrap_catalog","bootstrap_root_digest",
        "bootstrap_identity","documents","artifact_digest","artifact_root_path","wrong_native_discovery"},
        "exact root authority did not retain its rejection controls")
    root=path.parent
    installation=Path(value["candidate"]["installation"])
    require(installation==root/"private/native-installation" and installation.resolve()==installation,
            "component installation aliases another namespace")
    base_path=root/"private/input-runtime-config.json"
    require(value["base_config"]["path"]==str(base_path)
            and value["runtime_config"]["path"]==str(installation/"runtime-config.json")
            and value["service"]["sha256"]==expected_service,
            "native preparation changed its published paths or service")
    base_raw=pinned(base_path,value["base_config"]["sha256"])
    actual=pinned(installation/"runtime-config.json",value["runtime_config"]["sha256"])
    for name,key in (("hia-agent-worker","entry"),("worker.json","profile"),
                     ("evaluate-full-worker-capsule.bin","capsule"),("evaluate-full-worker.json","descriptor")):
        data=pinned(installation/name,value["candidate"][key]["sha256"])
        require(len(data)==value["candidate"][key]["bytes"],"prepared candidate extent differs")
    from pathlib import PurePosixPath
    release=installation/"store"
    folders=list(release.iterdir())
    require(len(folders)==1 and folders[0].is_dir() and not folders[0].is_symlink(),
            "mixed role package inventory differs")
    records=value.get("release_roles")
    require(type(records) is list and len(records)==364
            and len({r["name"] for r in records})==364
            and sorted(p.name for p in folders[0].iterdir())==sorted(r["name"] for r in records),
            "mixed release lost an original role")
    for row in records:
        name=row["name"]
        require(type(name) is str and PurePosixPath(name).parts==(name,),
                "prepared role path escapes its package")
        target=folders[0]/name
        data=pinned(target,row["sha256"])
        require(len(data)==row["bytes"] and stat.S_IMODE(target.lstat().st_mode)==row["mode"],
                "prepared role extent or mode differs")
    return value,base_path,base_raw,installation,actual

def frozen_wire_document(calls, reference):
    rows=[r for r in calls if r["tool"]=="hia_artifact"
          and r.get("response",{}).get("status")=="completed"
          and r["response"]["result"].get("artifact")==reference]
    require(len(rows)==1,"registered task artifact lacks one original wire import")
    source=rows[0]["arguments"].get("source",{})
    require(source.get("kind")=="utf8" and type(source.get("text")) is str,
            "registered component task did not use a complete UTF-8 import")
    raw=source["text"].encode("utf-8")
    require(pin(raw)["sha256"]==reference["sha256"],"registered task wire bytes differ from artifact")
    return read_json(raw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "parent-report", "parent-seal", "preparation-report", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("expected-runtime-source", "expected-hepta-source",
                 "expected-parent-sha256", "expected-seal-sha256",
                 "observer-source-commit", "expected-observer-sha256", "expected-preparation-sha256", "component-id"):
        parser.add_argument("--" + name, required=True)
    for name in ("candidate-service", "candidate-packer-report"):
        parser.add_argument("--" + name, type=Path)
    for name in ("expected-candidate-packer-sha256", "expected-candidate-service-sha256",
                 "expected-candidate-source"):
        parser.add_argument("--" + name)
    args = parser.parse_args(argv)
    require(args.candidate_service is not None, "bootstrap component requires its explicit native candidate service")
    require(not any((args.candidate_service, args.candidate_packer_report,
                    args.expected_candidate_packer_sha256, args.expected_candidate_service_sha256,
                    args.expected_candidate_source)) or
            all((args.candidate_service, args.candidate_packer_report,
                 args.expected_candidate_packer_sha256, args.expected_candidate_service_sha256,
                 args.expected_candidate_source)),
            "candidate service requires all independent source/report/image pins")
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "component diagnosis requires Python -I -B with assertions enabled")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "component diagnosis requires a non-root Linux x86-64 operator")
    require(re.fullmatch(r"[0-9a-f]{40}", args.observer_source_commit),
            "observer source commit is incomplete")
    os.umask(0o077)
    runtime, source = args.runtime_source.resolve(), args.hepta.resolve()
    output = args.output.resolve()
    parent_path, seal_path = args.parent_report.resolve(), args.parent_seal.resolve()
    require(not any(output.is_relative_to(path)
                    for path in (runtime, source, parent_path.parent)),
            "component output must be independent of product source and original evidence")
    observer_raw = pinned(Path(__file__).resolve(), args.expected_observer_sha256)
    terminal_reader_path = Path(__file__).resolve().with_name("hia_current_native_acceptance.py")
    terminal_reader, terminal_reader_raw = load_terminal_reader(terminal_reader_path)
    parent_raw = pinned(parent_path, args.expected_parent_sha256)
    seal_raw = pinned(seal_path, args.expected_seal_sha256)
    parent = read_json(parent_raw)
    selected = validate_parent(parent, args.expected_runtime_source, args.expected_hepta_source)
    validate_seal(read_json(seal_raw))
    preparation_path=args.preparation_report.resolve()
    preparation_raw=pinned(preparation_path,args.expected_preparation_sha256)
    preparation,prepared_base_path,prepared_base_raw,prepared_installation,prepared_config_raw=prepared_component(
        preparation_raw,preparation_path,args.expected_hepta_source,args.expected_candidate_service_sha256)
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    (output / "parent-report.original.json").write_bytes(parent_raw)
    (output / "parent-seal.original.json").write_bytes(seal_raw)
    report = {
        "schema": CANDIDATE_SCHEMA if args.candidate_service else SCHEMA,
        "status": "HOLD", "parent_status": "HOLD",
        "parent_report": {"path": str(parent_path), **pin(parent_raw)},
        "parent_seal": {"path": str(seal_path), **pin(seal_raw)},
        "observer": {"source_commit": args.observer_source_commit, **pin(observer_raw),
            "terminal_reader": {"source_commit": TERMINAL_READER_SOURCE,
                "path": str(terminal_reader_path), **pin(terminal_reader_raw)}},
        "product_sources": {}, "checks": {}, "commands": [], "transport_sessions": [],
        "preparation": {"path":str(preparation_path),**pin(preparation_raw)},
        "claims": {
            "parent_installation_qualified": False, "receipt_repaired": False,
            "native_installer_reinvoked": False, "fresh_agent_executed": False,
            "model_requests": 0, "true_maintenance_qualified": False,
            "loaded_machine_bytes_proven": False, "production_activated": False,
            "same_original_config_mutable_state_used_after_seal": False,
            "separate_native_bound_state_and_artifact_roots": True,
            "same_package_qualified": False,
            "scripted_observer_only": True,
            "archive_readback_repeated_by_this_observer": False,
            "candidate_service_instead_of_installed_service": args.candidate_service is not None,
        },
    }
    started = time.monotonic_ns()
    common = public = acceptance = transport = config = installation = binding = None
    client = None
    target = None
    native_control_sequence = 0
    cleanup_errors = []
    journal = (output / "calls.jsonl").open("xb")
    immutable = {parent_path: parent_raw, seal_path: seal_raw, Path(__file__).resolve(): observer_raw,
                 terminal_reader_path: terminal_reader_raw,preparation_path:preparation_raw}

    def save():
        report["elapsed_ns"] = time.monotonic_ns() - started
        raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
        with (output / "report.json").open("wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())

    def unchanged():
        for path, raw in immutable.items():
            require(ordinary(path) == raw, "original evidence or observer changed: " + str(path))
        for root, expected, name in (
            (runtime, args.expected_runtime_source, "runtime"),
            (source, args.expected_hepta_source, "hepta"),
        ):
            require(common.source_identity(root, expected) == report["product_sources"][name],
                    "product source changed during component diagnosis")
        require([common.source_import_inventory(root) for root in (source, runtime)]
                == report["source_imports"], "product observer imports changed")

    def run(label, command, timeout):
        unchanged()
        try:
            return acceptance.capture_owned(
                command, output, label, cwd=source, env=environment, timeout=timeout)
        finally:
            retained = output / (label + ".command.json")
            if retained.exists():
                report["commands"].append(read_json(retained.read_bytes()))
            save()
            unchanged()

    def close_transport():
        nonlocal transport
        if transport is not None:
            selected = transport
            transport = None
            session = {"initialize": selected.initialized, "protocol": selected.protocol_records}
            descriptor = os.dup(selected.stderr_file.fileno())
            try:
                selected.close()
                extent = os.fstat(descriptor).st_size
                require(extent <= 64 << 20, "native MCP stderr exceeded its capture bound")
                raw = os.pread(descriptor, extent + 1, 0)
                require(len(raw) == extent, "native MCP stderr capture was incomplete")
                session["stderr"] = raw.decode("utf-8", errors="replace")
                session["stderr_identity"] = pin(raw)
                stderr_path = output / ("native-mcp-session-" + str(len(report["transport_sessions"])) + ".stderr")
                stderr_path.write_bytes(raw)
                session["stderr_path"] = str(stderr_path)
                session["returncode"] = selected.process.returncode
            finally:
                os.close(descriptor)
                report["transport_sessions"].append(session)
                save()
            require(session["returncode"] == 0 and session["stderr_identity"]["bytes"] == 0,
                    "native MCP process did not close successfully")

    def native_control(role, query, *, cancelling=False):
        nonlocal native_control_sequence
        directory = Path(binding["controller_directory"])
        binary = directory / role
        raw = public.ordinary(binary, 2 << 20)
        require(pin(raw) == binding["roles"][role], "native control role changed before use")
        packet = acceptance.observation_frame(query)
        if cancelling:
            images = []
            for name in ("hia-worker-prepare", "hia-job-receipt"):
                image = public.ordinary(directory / name, 1 << 20)
                require(pin(image) == binding["roles"][name], "cancel authority or writer changed")
                images.append(image)
            packet = acceptance.cancellation_frame(query, *images)
        native_control_sequence += 1
        label = "native-control-" + str(native_control_sequence)
        row = acceptance.capture_owned([binary], output, label, cwd=private,
            env={**environment, "PATH": "", "LANG": "C", "LC_ALL": "C"}, timeout=15, packet=packet)
        report.setdefault("native_job_controls", []).append({"role": role, "query": query, "command": row})
        require(row["stderr"]["bytes"] == 0, "native job control emitted stderr")
        value = read_json(public.ordinary(output / (label + ".stdout"), 8 << 20))
        value, verification = terminal_reader.verify_native_terminal_observation(value, query, public)
        if verification is not None:
            report["native_job_controls"][-1]["independent_terminal_verification"] = verification
        save()
        return value

    def job_records():
        folder = Path(config["state_dir"]) / "jobs"
        if not folder.exists():
            return {}
        require(folder.is_dir() and not folder.is_symlink(), "native owner changed its durable job namespace")
        files = sorted(folder.glob("*.json"))
        require(len(files) <= 4096, "fresh campaign exceeded the complete native job inventory bound")
        records = {}
        for path in files:
            raw = public.ordinary(path, 4 << 20, mode=0o600)
            value = read_json(raw)
            query = acceptance.job_query(value, config, installation, target)
            require(path.name == query["job_id"] + ".json", "durable file name differs from its job")
            records[path.name] = {"pin": pin(raw), "record": value, "query": query}
        return records

    def reconcile_jobs(*, cancel_unconfirmed):
        records = job_records()
        for name, row in records.items():
            try:
                query = row["query"]
                try:
                    observed = native_control("hia-job-observation", query)
                except Exception as exc:
                    if not cancel_unconfirmed:
                        raise
                    row["initial_observation_error"] = str(exc)
                    observed = {}
                if observed.get("terminal_publication_confirmed") is not True and cancel_unconfirmed:
                    row["cancellation"] = native_control("hia-job-cancel", query, cancelling=True)
                    deadline = time.monotonic() + 30
                    while observed.get("terminal_publication_confirmed") is not True:
                        require(time.monotonic() < deadline, "original job terminal remains unconfirmed")
                        time.sleep(0.05)
                        observed = native_control("hia-job-observation", query)
                public.validate_observation(observed, query["job_id"])
                remote = Path(query["job_dir"])
                request = read_json(public.ordinary(remote / "request.json", 4 << 20, mode=0o600))
                require(all(request.get(key) == value for key, value in query.items()),
                        "native remote request differs from the original durable binding")
                terminal_raw = public.ordinary(remote / "exit.json", 4 << 20, mode=0o600)
                witness = read_json(public.ordinary(remote / "exit.witness.json", 4 << 20, mode=0o600))
                terminal = public.validate_witness(request, terminal_raw, witness, query["job_id"])
                require(terminal["exit_code"] == observed["exit_code"], "native observation and witnessed exit differ")
                row.update(observed=observed, terminal=pin(terminal_raw), witness=witness)
            except BaseException as exc:
                row["error"] = {"type": type(exc).__name__, "message": str(exc)}
                if not cancel_unconfirmed:
                    raise
                cleanup_errors.append("original native job " + name + ": " + str(exc))
            finally:
                report["original_native_jobs"] = records
                save()
        return records

    jobs_owned = False
    environment = None
    try:
        save()
        acceptance = load_runtime(runtime, "hia_current_native_acceptance.py",
                                  args.expected_runtime_source)
        fresh = load_runtime(runtime, "hia_current_native_agent.py", args.expected_runtime_source)
        common = load_runtime(runtime, "hia_native_helper_mcp_integration.py",
                              args.expected_runtime_source)
        public = load_runtime(runtime, "hia_installed_public_jobs_integration.py",
                              args.expected_runtime_source)
        report["product_sources"] = {
            "runtime": common.source_identity(runtime, args.expected_runtime_source),
            "hepta": common.source_identity(source, args.expected_hepta_source),
        }
        require(report["product_sources"] == parent["sources"],
                "actual source identity differs from the parent")
        report["source_imports"] = common.prepare_source_imports(
            [source, runtime], private / "qualification-import-cache")
        sys.path.insert(0, str(source))
        from tools.hia_agent_native_qualification import (
            ToolClient, Session, scripted_loop, campaign_binding,
        )
        from tools.hia_agent_native_transport import MCPStdio

        environment = {
            key: value for key, value in common.clean_environment().items()
            if not key.startswith(
                ("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))
        }
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        base_path = prepared_base_path
        installation = prepared_installation
        base_raw = ordinary(base_path)
        require(base_raw==prepared_base_raw,"prepared base config changed")
        base = read_json(base_raw)
        original_stdout = parent_path.parent / "native-worker-install.stdout"
        stdout_raw = ordinary(original_stdout)
        immutable.update({base_path: base_raw, original_stdout: stdout_raw})
        (output / "native-worker-install.original.stdout").write_bytes(stdout_raw)
        try:
            public.install_receipt(stdout_raw, selected["package_sha256"])
        except RuntimeError as exc:
            require(str(exc) == RECEIPT_ERROR, "original receipt refusal changed")
            report["retained_receipt_refusal"] = {
                "status": "HOLD", "type": type(exc).__name__, "message": str(exc),
                "stdout": pin(stdout_raw), "package_sha256": selected["package_sha256"],
            }
        else:
            raise ValueError("original receipt no longer has the parent failure")
        catalog_path = source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
        catalog = public.ordinary(catalog_path, 1 << 20)
        config_path, config, manifest_path, binding = public.installed_binding(
            installation, base, catalog)
        report["installed_binding"] = binding
        report["native_catalog"] = pin(catalog)
        report["checks"]["original_strict_nineteen_role_binding"] = True
        require(binding["runtime_config_sha256"]==preparation["runtime_config"]["sha256"]
                and binding["worker_entry_sha256"]==preparation["candidate"]["entry"]["sha256"]
                and binding["controller_manifest_sha256"]==preparation["controller"]["manifest_sha256"],
                "public installed binding differs from actual native preparation")
        target = config["hosts"][HOST]["ssh_target"]
        require(type(target) is str and target and not target.startswith("-")
                and not any(ord(char) < 32 for char in target), "unsafe existing SSH target")
        for name, state in (
            ("controller", config["state_dir"]),
            ("worker", config["hia_worker"]["state_root"]),
            ("owner", config["hosts"][HOST]["remote_state_dir"]),
        ):
            path = Path(state)
            require(path.is_absolute() and path.resolve() == path
                    and path.is_relative_to(preparation_path.parent / "private")
                    and not path.is_relative_to(installation),
                    "mutable state is outside the native-bound component private authority")
            report.setdefault("mutable_state_roots", {})[name] = str(path)
        require(job_records() == {}, "component requires an unused private job namespace")
        report["initial_native_jobs"] = {}
        service = Path(selected["depot"]) / "hia-mcp-service"
        raw = public.ordinary(service, 64 << 20, mode=0o500)
        require(raw[:7] == b"\x7fELF\x02\x01\x01"
                and pin(raw) == selected["members"]["hia-mcp-service"],
                "actual service differs from the parent's installed member")
        immutable[service] = raw
        immutable[config_path] = ordinary(config_path)
        immutable[manifest_path] = ordinary(manifest_path)
        report["service"] = {"path": str(service), **pin(raw)}
        if args.candidate_service:
            candidate_path = args.candidate_service.resolve()
            proof_path = args.candidate_packer_report.resolve()
            require(not any(candidate_path.is_relative_to(path) for path in
                            (runtime, source, parent_path.parent)),
                    "candidate service must remain outside original source and evidence")
            candidate_raw = pinned(candidate_path, args.expected_candidate_service_sha256)
            proof_raw = pinned(proof_path, args.expected_candidate_packer_sha256)
            proof = validate_candidate_packer(
                read_json(proof_raw), selected["members"]["hia-mcp-service"],
                candidate_raw, args.expected_hepta_source, args.expected_candidate_source)
            immutable[candidate_path] = candidate_raw
            immutable[proof_path] = proof_raw
            report["original_installed_service"] = report["service"]
            report["candidate_service_authority"] = {
                "source_commit": args.expected_candidate_source,
                "native_packer_report": {"path": str(proof_path), **pin(proof_raw)},
                "changed_config_source": proof["changed_source"],
                "changed_config_image": proof["changed_config_image"],
                "externally_pinned_report_consumed": True,
                "native_packer_reexecuted_by_this_consumer": False,
                "installed_parent_qualification_inherited": False,
            }
            service = candidate_path
            report["service"] = {"path": str(service), **pin(candidate_raw)}
        command = [str(service), str(config_path), binding["runtime_config_sha256"],
                   str(manifest_path), binding["controller_manifest_sha256"]]
        report["service_argv"] = command
        report["original_limits"] = {
            "mcp_request_timeout_seconds": 180, "native_worker_config": {
                key: config["hia_worker"][key] for key in ("timeout_seconds", "memory_max_bytes")
            },
            "native_owner_suite_timeout_seconds": 3600,
            "transport_and_child_cleanup": "unchanged selected R6/D6 observer functions",
        }
        # Retain the original strict same-host/kernel check without a new account
        # or SSH configuration. This sentinel belongs only to the component.
        sentinel = private / "same-host-sentinel"
        sentinel.write_bytes(os.urandom(32))
        info = sentinel.stat()
        run("same-host", [
            "ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", target,
            "/usr/bin/stat -c '%d:%i:%u:%a' -- " + shlex.quote(str(sentinel)),
        ], 15)
        require((output / "same-host.stdout").read_bytes().strip()
                == f"{info.st_dev}:{info.st_ino}:{os.geteuid()}:600".encode(),
                "existing SSH is not the selected same-host filesystem")
        run("same-kernel", [
            "ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", target,
            "/usr/bin/cat -- /proc/sys/kernel/random/boot_id " + shlex.quote(str(sentinel)),
        ], 15)
        require((output / "same-kernel.stdout").read_bytes()
                == Path("/proc/sys/kernel/random/boot_id").read_bytes() + sentinel.read_bytes(),
                "existing SSH kernel or nonce differs")

        def open_transport():
            unchanged()
            require(public.installed_binding(installation, base, catalog)[3] == binding,
                    "installed native identity drifted before launch")
            return MCPStdio(command, cwd=source, env=environment, timeout=180)

        campaign = campaign_binding(component_namespace(
            args.component_id, output, args.expected_parent_sha256))
        report["campaign"] = campaign
        save()
        jobs_owned = True
        transport = open_transport()
        listing = transport.list_tools()
        expected_hia = validate_listing(listing, read_json(catalog))
        report["tools_list"] = listing
        client = ToolClient(transport.call, catalog_path=catalog_path,
                            journal=lambda row: common.record(journal, row))
        session = Session(client, prefix=campaign["request_prefix"])
        scenario = scripted_loop(session, target_slot=campaign["target_slot"])
        report["scenario"], report["calls"] = scenario, client.records
        require({row["tool"] for row in client.records} == expected_hia,
                "component did not execute all eleven original HIA tools")
        report["checks"]["eleven_original_hia_tools_including_adopt_rollback"] = True
        save()

        def pages(name):
            result, cursor, seen = [], None, set()
            while True:
                value = common.generic_call(
                    transport, name, {"limit": 32, "after_id": cursor}, journal)
                result.append(value)
                following = value.get("next_after_id")
                if following is None:
                    return result
                require(type(following) is str and following not in seen,
                        "native metadata cursor repeated")
                seen.add(following)
                cursor = following

        history, archive = pages("request_history"), pages("request_archive")
        usage = common.generic_call(transport, "usage_stats", {}, journal)
        report["metadata_routes"] = {
            "history": history, "archive": archive, "usage": usage,
            "readback": acceptance.validate_audit(history, archive, usage),
        }
        report["checks"]["three_original_metadata_routes"] = True
        original = next(
            row for row in client.records
            if row["tool"] == "hia_artifact"
            and row.get("response", {}).get("status") == "completed")
        before = {
            name: row["pin"] for name, row in
            reconcile_jobs(cancel_unconfirmed=False).items()
        }
        require(before, "component retained no original durable jobs")
        close_transport()
        transport = open_transport()
        common.record(journal, {"phase": "restart_intent", "original_call": original})
        replay = transport.call(original["tool"], original["arguments"])
        common.record(journal, {"phase": "restart_response", "response": replay})
        require(replay == original["response"]
                and {name: row["pin"] for name, row in job_records().items()} == before,
                "restart changed the original response or created/rewrote a durable job")
        report["restart_replay"] = {
            "original_call": original, "response": replay, "jobs_before_and_after": before,
        }

        # The same product reader used by the real Agent verifies a fresh-key
        # execution here. The actor remains this scripted observer.
        evaluations=[r for r in client.records if r["tool"]=="hia_evaluate"
                     and r.get("response",{}).get("status")=="completed"
                     and r["response"]["result"]==scenario["evaluation"]]
        require(len(evaluations)==1,"component lacks its exact original evaluation")
        original_evaluation=evaluations[0]
        task_binding={"context":original_evaluation["arguments"]["context"]}
        descriptor={"catalog_sha256":pin(catalog)["sha256"],"request_prefix":campaign["request_prefix"]}
        _,evaluation_arguments=fresh.cold_evaluation_request(
            client.records,{"build":scenario["candidate_build"],"evaluation":scenario["evaluation"]},
            task_binding,descriptor,campaign["request_prefix"]+"/observer-cold-evaluate")
        contexts=[r for r in client.records if r["tool"]=="hia_context"
                  and r.get("response",{}).get("status")=="completed"
                  and r["response"]["result"]["context"]==task_binding["context"]]
        require(len(contexts)==1,"component context was not uniquely frozen")
        context_arguments=contexts[0]["arguments"]
        task={name:frozen_wire_document(client.records,context_arguments[name])
              for name in ("workload","objective")}
        task["cost_policy"]=frozen_wire_document(client.records,context_arguments["budget"]["cost_policy"])
        require(len(task["workload"]["cases"])==256,"component lost the exhaustive scalar-u8 workload")
        recovery_started=time.monotonic()
        recovery={"actor":"scripted_observer","second_model_turn":False,
            "original_evaluation":original_evaluation,"request":evaluation_arguments,
            "same_context_workload_and_remaining_execution_budget":True,
            "shared_observer_deadline_seconds":180,"rpc_calls":[],"artifacts":{},
            "live_loaded_memory_bytes_proved":False}
        report["restart_execution"]=recovery
        save()
        deadline=recovery_started+180
        tools={row["name"]:row for row in read_json(catalog)["tools"]}
        def recovered_call(tool,arguments):
            return fresh.observer_call(transport,tool,arguments,tools[tool],
                                       recovery["rpc_calls"],deadline,save)
        response=recovered_call("hia_evaluate",evaluation_arguments)
        recovery["response"]=response
        evaluated=reconcile_jobs(cancel_unconfirmed=False)
        recovery["native_job"]=fresh.verify_cold_job(
            before,evaluated,evaluation_arguments,recovery["rpc_calls"][0].get("operation"))
        documents={}
        for phase,result in (("original",scenario["evaluation"]),("recovered",response["result"])):
            documents[phase]={};recovery["artifacts"][phase]={}
            for name in ("evaluation_receipt","measurements","full_cost_ledger"):
                reference=result[name]
                raw=fresh.observer_read_artifact(recovered_call,reference,pin(catalog)["sha256"])
                path=output/("restart-"+phase+"-"+name+".json")
                with path.open("xb") as stream:
                    stream.write(raw);stream.flush();os.fsync(stream.fileno())
                require(pin(ordinary(path))["sha256"]==reference["sha256"],"cold artifact changed during retention")
                documents[phase][name]=read_json(raw)
                recovery["artifacts"][phase][name]={"reference":reference,"path":str(path),**pin(raw)}
                save()
        recovery["verification"]=fresh.verify_cold_results(
            task,context_arguments,evaluation_arguments,scenario["evaluation"],response["result"],documents)
        final_jobs=reconcile_jobs(cancel_unconfirmed=False)
        require(all(name in final_jobs and final_jobs[name]["pin"]==row["pin"]
                    for name,row in evaluated.items()),"cold evidence reads changed an original job")
        recovery["retained_read_jobs"]=sorted(set(final_jobs)-set(evaluated))
        recovery["elapsed_seconds"]=time.monotonic()-recovery_started
        require(recovery["elapsed_seconds"]<=180,"cold observer exceeded its original shared deadline")
        report["checks"]["same_candidate_executes_full_registered_workload_after_service_restart"]=True

        close_transport()
        report["checks"]["native_restart_exact_response_without_new_job"] = True
        owner = output / "native-owner-controls"
        run("native-owner-controls", acceptance.isolated_module_command(
            source, "tools.qualify_hia_mcp_service_owner", private / "owner-import-cache",
            ["--service", service, "--config", config_path,
             "--manifest", manifest_path, "--output", owner]), 3600)
        owner_report = read_json((owner / "qualification.json").read_bytes())
        require(owner_report.get("passed") is True
                and owner_report.get("service_sha256")
                == report["service"]["sha256"]
                and {"pending-ping-and-cancellation",
                     "concurrent-64-rejections-and-fd-release"}
                <= {row["name"] for row in owner_report.get("cases", [])},
                "original native custody/cancellation/concurrency suite did not finish")
        report["owner_controls"] = owner_report
        report["checks"]["original_native_owner_suite"] = True
        require(public.installed_binding(installation, base, catalog)[3] == binding,
                "installed native bytes changed during component diagnosis")
        prepared_component(preparation_raw,preparation_path,args.expected_hepta_source,args.expected_candidate_service_sha256)
        unchanged()
        report["checks"]["final_parent_source_receipt_and_installed_bytes_unchanged"] = True
        report["status"] = COMPONENT_SUCCESS
    except BaseException as exc:
        report["error"] = {
            "type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc(),
        }
    finally:
        if client is not None:
            report["calls"] = client.records
        try:
            close_transport()
        except BaseException as exc:
            cleanup_errors.append(str(exc))
        if report["status"] != COMPONENT_SUCCESS and jobs_owned and binding is not None:
            try:
                reconcile_jobs(cancel_unconfirmed=True)
            except BaseException as exc:
                cleanup_errors.append("original native job reconciliation: " + str(exc))
        try:
            for path, raw in immutable.items():
                require(ordinary(path) == raw, "immutable input changed: " + str(path))
            report["parent_report_and_receipt_unchanged"] = True
        except BaseException as exc:
            cleanup_errors.append(str(exc))
        report["cleanup_errors"] = cleanup_errors
        if cleanup_errors:
            report["status"] = "HOLD"
        journal.close()
        report["journal"] = pin((output / "calls.jsonl").read_bytes())
        save()
    print(json.dumps({
        "status": report["status"], "parent_status": "HOLD",
        "report": str(output / "report.json"), "checks": report["checks"],
    }, sort_keys=True))
    return 0 if report["status"] == COMPONENT_SUCCESS else 1


if __name__ == "__main__":
    raise SystemExit(main())
