#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify the complete installed HIA Worker through real hepta-runtime MCP.

This additive lane keeps the original identity-helper lane unchanged. It builds
an actual source-bound cold Store release, selects its installed ELF through the
existing fixed runtime argv, and preserves the original eleven-tool lifecycle,
lease, replay and wrong-pin controls. It adds explicit v9 word lowering-proof refusals and v8 schema refusals.
The current word operations remain outside the admitted native proof profile. Python remains the test client and independent lease observer.
The disposable GitHub-runner route is unchanged. A separately explicit operator
route binds the real host, private namespace and existing user manager; it never
invents GitHub environment variables or modifies global SSH/service settings.
No production deployment, unseen-model learning, universal safety, or net
optimization benefit follows from a successful finite integration run.
"""
from __future__ import annotations

import argparse
import copy
from hashlib import sha1, sha256
from importlib.machinery import PathFinder
from importlib.util import module_from_spec
import json
import os
from pathlib import Path
import pwd
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import time
import traceback

import types


def _shared_helpers():
    """Execute the captured, unchanged original harness bytes without pyc lookup."""
    path = Path(__file__).with_name("hia_native_helper_mcp_integration.py")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > 512 * 1024:
            raise RuntimeError("original harness must be an ordinary bounded source file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(512 * 1024 + 1)
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise RuntimeError("original harness changed during captured read")
    finally:
        os.close(fd)
    if sha256(raw).hexdigest() != "f96987e0cd19ae694a98e7b1b3daa611d3422a5d2f733db702664f1f22887487":
        raise RuntimeError("original shared harness differs from the reviewed source")
    module = types.ModuleType("hia_installed_worker_shared_harness")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def _native_input_helpers():
    """Load the reviewed complete-source reader from captured bytes, without pyc lookup."""
    path = Path(__file__).with_name("hia_installed_native_inputs.py")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 512 * 1024:
            raise RuntimeError("native input reader must be an ordinary bounded source file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(512 * 1024 + 1)
        after = os.fstat(fd)
        named = os.stat(path, follow_symlinks=False)
        fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
        if len(raw) != before.st_size or any(
                getattr(before, field) != getattr(after, field)
                or getattr(before, field) != getattr(named, field) for field in fields):
            raise RuntimeError("native input reader changed during captured read")
    finally:
        os.close(fd)
    if sha256(raw).hexdigest() != "fbf0ca6f0b0029e81179a597ac0b1cfca75735a316d94944a356d0cb33b78383":
        raise RuntimeError("native input reader differs from the reviewed source")
    module = types.ModuleType("hia_installed_worker_native_inputs")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    if module.read_regular(path, 512 * 1024) != raw:
        raise RuntimeError("native input reader changed after source loading")
    return module


_shared = _shared_helpers()
_native_inputs = _native_input_helpers()
encoded = _shared.encoded
require = _shared.require
digest = _shared.digest
write_json = _shared.write_json
record = _shared.record
clean_environment = _shared.clean_environment
source_import_inventory = _shared.source_import_inventory
prepare_source_imports = _shared.prepare_source_imports
consumer_main = _shared.consumer_main
Consumer = _shared.Consumer
DisposableSSH = _shared.DisposableSSH
generic_call = _shared.generic_call
retain_failed_worker_output = _shared.retain_failed_worker_output
job_ids = _shared.job_ids
invocation_matches = _shared.invocation_matches


def _operator_helpers():
    """Execute the pinned operator-only adapter from physical source, without pyc."""
    path = Path(__file__).with_name("hia_operator_loopback.py")
    raw = _native_inputs.read_regular(path, 512 * 1024)
    require(sha256(raw).hexdigest() == "63122c5bcb88fdb018b5055cc44dafef72ad57cb5853748bce87d0a598f2d4d0",
            "operator transport helper differs from the reviewed source")
    module = types.ModuleType("hia_installed_worker_operator_transport")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    require(_native_inputs.read_regular(path, 512 * 1024) == raw,
            "operator transport helper changed after captured-source loading")
    return module


def execution_authorization(args):
    """Keep CI authorization explicit and admit an independent physical operator scope."""
    if args.allow_operator_loopback_sshd:
        require(not args.allow_disposable_sshd, "operator and disposable CI authorization are distinct")
        helpers = _operator_helpers()
        identity = helpers.admit(args.operator_root, args.output,
            args.operator_machine_id_sha256, args.operator_uid, os.environ,
            _native_inputs.read_regular)
        return helpers, identity
    require(args.operator_root is None and args.operator_machine_id_sha256 is None
            and args.operator_uid is None, "operator identity requires explicit operator authorization")
    require(args.allow_disposable_sshd and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "this test requires an explicitly authorized disposable GitHub-hosted runner")
    return None, None


def source_identity(root, expected):
    """Keep the original checks and bind every tracked byte and actual Git mode.

    Both entry and terminal callers execute a fresh capture. The compact digest
    summarizes observed physical files; it is not an execution-memory attestation.
    """
    baseline = _shared.source_identity(root, expected)
    captured = _native_inputs.capture_committed_source(root, expected)
    require(captured["head"] == baseline["commit"] and captured["tree"] == baseline["tree"],
            "complete physical source differs from its selected commit or tree")
    return {**baseline, "physical_source": {
        "files": captured["file_count"], "bytes": captured["total_bytes"],
        "manifest_sha256": sha256(encoded(captured["files"])).hexdigest(),
        "mode_contract": "exact_regular_100644_or_100755"}}


def bind_native_source_tree(hepta, sources, expected_source, read_regular):
    """Bind the admitted source bytes to the selected immutable Git tree.

    Git status alone trusts assume-unchanged and skip-worktree. The native
    cold reader supplies its complete source closure, including the support
    contract; compare every actual file with that closure and its Git blob.
    """
    require(type(sources) is dict and bool(sources),
            "native cold admission omitted its complete source closure")
    actual_blobs = {}
    for name, expected in sources.items():
        require(type(name) is str and re.fullmatch(r"[A-Za-z0-9_./-]+", name) is not None
                and not name.startswith("/")
                and all(part not in {"", ".", ".."} for part in name.split("/"))
                and type(expected) is str and re.fullmatch(r"[0-9a-f]{64}", expected) is not None,
                "native cold admission contains an invalid source identity")
        raw = read_regular(hepta / name, 64 * 1024 * 1024, allow_empty=True)
        require(sha256(raw).hexdigest() == expected,
                "actual native cold source differs from its admitted bytes: " + name)
        actual_blobs[name] = sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    tree = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(hepta), "ls-tree", "-r", "-z",
         expected_source, "--", *sorted(sources)],
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0"), timeout=30)
    expected_blobs = {}
    for entry in tree.split(b"\0"):
        if entry:
            metadata, name = entry.split(b"\t", 1)
            mode, kind, blob = metadata.split(b" ")
            require(mode in {b"100644", b"100755"} and kind == b"blob",
                    "native cold source closure must contain tracked ordinary files")
            expected_blobs[name.decode("ascii")] = blob.decode("ascii")
    require(actual_blobs == expected_blobs,
            "actual native cold source closure differs from the selected Git commit")
    return sha256(encoded(sources)).hexdigest()


def admit_installed_cold_compiler(hepta, cold_report, expected_source):
    """Use the selected Hepta native-v2 gate, retaining its actual physical inputs.

    The location index grants no qualification. Its three actual generation
    files are admitted by read_cold_build_inputs and the complete unchanged
    native report gate. This client adds an immutable Git-source binding; it
    neither synthesizes a hosted report nor bypasses a missing native input.
    """
    from tools.hia_cold_compiler import _regular, read_cold_build_inputs
    from tools.hia_release_contract import ROOT as selected_root
    require(hepta.is_absolute() and selected_root.resolve(strict=True) == hepta
            and type(expected_source) is str
            and re.fullmatch(r"[0-9a-f]{40}", expected_source) is not None,
            "native cold reader does not belong to the selected Hepta source")
    admitted = read_cold_build_inputs(cold_report)
    require(admitted.native and admitted.source_head == expected_source,
            "installed Worker requires native-v2 cold inputs from the selected commit")
    closure_sha = bind_native_source_tree(hepta, admitted.sources, expected_source, _regular)
    admitted.unchanged()
    binding = {"domain": "native-v2", "source_head": expected_source,
        "source_closure_sha256": closure_sha,
        "source_files": len(admitted.sources),
        "cold_report_sha256": sha256(admitted.report_bytes).hexdigest(),
        "location_index_sha256": sha256(admitted.location_bytes).hexdigest(),
        "compiler_sha256": sha256(admitted.compiler_bytes).hexdigest(),
        "compiler_bytes": len(admitted.compiler_bytes),
        "compiler_path": str(admitted.compiler),
        "generation_paths": [str(path) for path, _ in admitted.generations],
        "qualification_granted_by_client": False}
    return admitted, binding


def inspect_installed_role_capsule(installation):
    """Read every current full-Worker role from the actual installed capsule.

    The builder and native authority issue the capsule. This independent
    readback binds each current inventory ordinal to the exact installed file;
    enumerating source role names alone is not installation evidence.
    """
    from tools.hia_cold_compiler import _regular
    from tools.hia_native_cold_admission import read_json
    from tools.generate_hia_read_capsule import MAX_ROLE_BYTES
    from tools.generate_hia_readonly_worker_capsule import CAPSULE_MAX, NATIVE_MANIFEST
    from tools.generate_hia_worker_evaluate_launcher import inventory

    descriptor_path = installation / "evaluate-full-worker.json"
    descriptor_raw = _regular(descriptor_path, 65536)
    descriptor = read_json(descriptor_raw)
    require(type(descriptor) is dict and set(descriptor) == {
        "schema", "launcher", "launcher_sha256", "release", "capsule", "capsule_sha256"}
        and descriptor["schema"] == "hepta.hia.evaluate-full-worker.v1",
        "installed full-Worker descriptor has an unexpected shape")
    selected = {}
    for name in ("release", "launcher", "capsule"):
        relative = descriptor[name]
        require(type(relative) is str and re.fullmatch(r"[A-Za-z0-9_./-]+", relative) is not None
                and not relative.startswith("/")
                and all(part not in {"", ".", ".."} for part in relative.split("/")),
                "installed full-Worker descriptor contains an invalid path")
        selected[name] = installation / relative
    require(selected["launcher"] == selected["release"] / "hia-agent-evaluate-full-launcher"
            and selected["capsule"] == installation / "evaluate-full-worker-capsule.bin",
            "installed full-Worker descriptor selects a different role or capsule")
    launcher_raw = _regular(selected["launcher"], MAX_ROLE_BYTES)
    capsule = _regular(selected["capsule"], CAPSULE_MAX)
    require(sha256(launcher_raw).hexdigest() == descriptor["launcher_sha256"]
            and sha256(capsule).hexdigest() == descriptor["capsule_sha256"],
            "installed full-Worker launcher or capsule differs from its descriptor")
    names = inventory()
    require(type(names) is tuple and bool(names) and len(names) == len(set(names))
            and all(type(name) is str and re.fullmatch(r"[A-Za-z0-9_.-]+", name) is not None
                    and name not in {".", ".."} for name in names),
            "current full-Worker inventory contains missing, duplicate or invalid roles")
    require(len(capsule) >= 56, "installed full-Worker capsule header is truncated")
    magic, version, count, dossier, config, documents, artifact = struct.unpack_from("<8s6Q", capsule)
    require(magic == NATIVE_MANIFEST == b"HIANCP01" and version == 1
            and count == len(names)
            and len(capsule) == 56 + 48 * count + dossier + config + documents + artifact,
            "installed full-Worker capsule omits or adds roles or trailing sections")
    rows = []
    for number, name in enumerate(names, 1):
        ordinal, size, expected = struct.unpack_from("<2Q32s", capsule, 56 + 48 * (number - 1))
        actual = _regular(selected["release"] / name, MAX_ROLE_BYTES)
        require(ordinal == number and len(actual) == size and sha256(actual).digest() == expected,
                "installed full-Worker role differs from its capsule: " + name)
        rows.append({"ordinal": number, "name": name, "bytes": size, "sha256": expected.hex()})
    for row in rows:
        actual = _regular(selected["release"] / row["name"], MAX_ROLE_BYTES)
        require(len(actual) == row["bytes"] and sha256(actual).hexdigest() == row["sha256"],
                "installed full-Worker role changed during readback: " + row["name"])
    require(_regular(descriptor_path, 65536) == descriptor_raw
            and _regular(selected["capsule"], CAPSULE_MAX) == capsule,
            "installed full-Worker descriptor or capsule changed during role readback")
    return {"descriptor_sha256": sha256(descriptor_raw).hexdigest(),
            "launcher_sha256": sha256(launcher_raw).hexdigest(),
            "capsule_sha256": sha256(capsule).hexdigest(), "role_count": count, "roles": rows}


def word_assembly(load_order, store_order, *, schema="hepta.hia.program.v9"):
    require((load_order, store_order) in {("le", "be"), ("be", "le")},
            "word case must select both opposite endian operations")
    return (
        f"hia-asm.v1 {schema} versioned_word_{load_order}_{store_order}\n"
        "fn f0(r0:readbuf,r1:mutbuf,r2:mutbuf) -> (u32) "
        "effects(read,write,trap) entry(b0)\n"
        "block b0(r0:readbuf,r1:mutbuf,r2:mutbuf)\n"
        '  zero:usize = const() {"value":0}\n'
        f"  word:u64 = buffer.load.u64.{load_order}(r0,zero)\n"
        f"  _ = buffer.store.u64.{store_order}(r1,zero,word)\n"
        '  result:u32 = const() {"value":8}\n'
        "  ret(result)\nend\n"
    )


def require_native_checker(proof, bundle_sha, *, expected_status="proved"):
    checks = proof.get("checks")
    require(type(checks) is list and bool(checks), "native verification omitted scoped checks")
    for check in checks:
        checker = check.get("checker", {})
        native = checker.get("native") if type(checker) is dict else None
        installation = checker.get("installation") if type(checker) is dict else None
        require(type(checker) is dict and "python" not in checker
                and type(native) is dict and type(native.get("profile")) is str
                and 1 <= len(native["profile"]) <= 128
                and type(native.get("image_sha256")) is str
                and re.fullmatch(r"[0-9a-f]{64}", native["image_sha256"]) is not None
                and type(installation) is dict
                and installation.get("native_helpers_sha256") == bundle_sha,
                "actual native Worker proof omitted its exclusive native checker and installation binding")
    require(all(check["status"] == expected_status for check in checks),
            "requested native proof outcomes differ from the declared expectation")


def run_v9_word_cases(client, session_type, prefix, bundle_sha):
    """Exercise the current proof boundary; do not execute unproved word images."""
    payload = bytes.fromhex("0123456789abcdef")
    records = []
    for load_order, store_order in (("le", "be"), ("be", "le")):
        session = session_type(client, prefix=prefix + "/word-" + load_order)
        discovery = client.result("hia_describe", {"section": "primitives",
                                                   "language_schema": "hepta.hia.program.v9"})
        require(discovery["catalog_sha256"] == session.catalog_sha256,
                "explicit v9 discovery changed the pinned catalog")
        workload = {"schema": "hepta.hia.agent.workload.v2",
            "foreign_buffer_exports": [{"function": "f0", "max_buffer_bytes": 8}],
            "cases": [{"function": "f0", "arguments": [{"bytes_hex": payload.hex()},
                {"byte_length": 8, "fill_byte": 165}, {"byte_length": 0, "fill_byte": 0}],
                "expected": {"status": "returned", "values": [8]}}],
            "warmup_iterations": 0, "repetitions": 1}
        objective = {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
            "required_claims": ["lowering_refinement"],
            "allow_unchanged": True, "min_improvement_ratio": 0.0}
        session.freeze(workload, objective=objective,
                       budget={"max_candidates": 4, "max_total_wall_ms": 120000})
        program = session.import_program(word_assembly(load_order, store_order), format="hia-asm.v1")
        # Representation admission and emission are not lowering-refinement proof.
        # The profile is currently v1-v8. Never evaluate or adopt this v9 image.
        built = session.emit(program, receipts=[])
        proof = session.verify(program, subject={"kind": "native_artifact",
            "backend_profile": session.backend, "native_artifact": built["native_artifact"],
            "build_receipt": built["build_receipt"]}, claims=["lowering_refinement"])
        require_native_checker(proof, bundle_sha, expected_status="unsupported")
        require([check.get("claim") for check in proof["checks"]] == ["lowering_refinement"],
                "word refusal refers to a different requested property")
        old_source = session.artifact(word_assembly(load_order, store_order, schema="hepta.hia.program.v8"))
        refused = client.call("hia_candidate", session.arguments(change={
            "kind": "import", "format": "hia-asm.v1", "source": old_source}), expected_status="rejected")
        records.append({"load_order": load_order, "store_order": store_order,
            "program": program, "build": built, "required_claims": ["lowering_refinement"],
            "expected_lowering_status": "unsupported", "lowering_refinement": proof,
            "v8_refusal": refused, "word_workload_executed": False,
            "word_artifact_evaluated_or_adopted": False, "word_lowering_proved": False})
    return records


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--runtime-source", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    parser.add_argument("--cold-report", type=Path, required=True)
    parser.add_argument("--store-package", type=Path, required=True)
    parser.add_argument("--expected-package-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--allow-disposable-sshd", action="store_true")
    parser.add_argument("--allow-operator-loopback-sshd", action="store_true")
    parser.add_argument("--operator-root", type=Path)
    parser.add_argument("--operator-machine-id-sha256")
    parser.add_argument("--operator-uid", type=int)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True,
            "joint qualification requires Python -I -B")
    operator_helpers, operator_identity = execution_authorization(args)
    require(sys.platform == "linux" and os.uname().machine == "x86_64",
            "the selected image contract is Linux x86_64 LP64")
    os.umask(0o077)
    output = args.output.absolute() if operator_helpers is not None else args.output.resolve()
    if operator_helpers is None:
        require(output.is_relative_to(Path(os.environ["RUNNER_TEMP"]).resolve()),
                "evidence must live in this runner's temporary directory")
    output.mkdir(mode=0o700)
    private = output.with_name(output.name + ".private")
    private.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.hia-installed-worker-integration.v1",
              "status": "STARTED", "checks": {}, "transport_sessions": [],
              "scope": {"transport": "actual_stdio_mcp_to_existing_owner_over_loopback_openssh",
                        "native_helpers": "actual_complete_installed_worker_bundle",
                        "worker_entry": "actual_installed_HIA_ELF",
                        "test_client_and_consumer": "hosted_python_validation_clients",
                        "production_deployed": False,
                        "observed_native_worker_tool_lifecycle": False,
                        "fresh_model_learning_test": False,
                        "net_optimization_benefit_proved": False}}
    if operator_identity is not None:
        report["schema"] = "hepta.runtime.hia-installed-worker-integration.operator.v1"
        report["operator_host"] = operator_identity
        report["scope"]["github_actions_qualification"] = False
        report["scope"]["execution_environment"] = "explicit_physical_operator_private_loopback"
    journal = (output / "calls.jsonl").open("xb")
    ssh = transport = consumer = client = None
    config_path = None
    cleanup_errors = []
    started = time.monotonic_ns()
    env = clean_environment()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    runtime = args.runtime.resolve()
    hepta = args.hepta.resolve()
    runtime_source = args.runtime_source.resolve()
    state_root = private / "worker-state"
    inputs = output / "inputs"
    inputs.mkdir(mode=0o700)

    def save():
        report["elapsed_ns"] = str(time.monotonic_ns() - started)
        if client is not None:
            report["calls"] = client.records
        write_json(output / "report.json", report)

    def close_transport():
        nonlocal transport
        if transport is not None:
            report["transport_sessions"].append({
                "initialize": transport.initialized, "protocol": transport.protocol_records,
                "stderr": transport.stderr()})
            transport.close()
            transport = None
            save()

    def open_transport(config_path):
        check_import_sources()
        from tools.hia_agent_native_transport import MCPStdio
        return MCPStdio([str(runtime), "mcp", "--path", str(output),
                         "--runtime-config", str(config_path)],
                        cwd=runtime_source, env=ssh.env, timeout=180)

    def check_import_sources():
        observed = [source_import_inventory(root) for root in (hepta, runtime_source)]
        require(observed == report["python_source_imports"],
                "Python import sources changed during qualification")
        if operator_helpers is not None and ssh is not None:
            ssh.unchanged()

    def checked_call(tool, arguments):
        check_import_sources()
        response = transport.call(tool, arguments)
        check_import_sources()
        return response

    try:
        save()
        report["sources"] = {
            "runtime": source_identity(runtime_source, args.expected_runtime_source),
            "hepta": source_identity(hepta, args.expected_hepta_source)}
        report["runtime_binary_sha256"] = digest(runtime)
        report["client_sha256"] = digest(__file__)
        report["python"] = {"executable": sys.executable, "version": sys.version}
        report["python_source_imports"] = prepare_source_imports(
            [hepta, runtime_source], private / "qualification-import-cache")
        sys.path.insert(0, str(hepta))
        cold_inputs, report["cold_source_binding"] = admit_installed_cold_compiler(
            hepta, args.cold_report, args.expected_hepta_source)
        compiler, cold_bytes = cold_inputs.compiler, cold_inputs.report_bytes
        from tools.build_hia_worker_release import build
        from tools.bind_hia_installed_worker_provider import bind as bind_provider
        from tools.hia_agent_native_qualification import ToolClient, Session, scripted_loop, campaign_binding
        package = args.store_package.resolve(strict=True)
        require(re.fullmatch(r"[0-9a-f]{64}", args.expected_package_sha256) is not None
                and digest(package) == args.expected_package_sha256,
                "actual Store package differs from the explicitly selected SHA-256")
        installation = output / "native-installation"
        bundle, bundle_sha = build(installation, compiler, args.cold_report.resolve(), package,
                                  args.expected_package_sha256, readonly_artifact_roots=(inputs,))
        entry = installation / "hia-agent-worker"
        require(entry.is_file() and entry.read_bytes()[:4] == b"\x7fELF",
                "complete native Worker installation did not produce its installed ELF entry")
        require((installation / "evaluate-full-worker.json").is_file(),
                "installed Worker lacks the full native evaluation capsule descriptor")
        require(bundle == installation / "worker.json" and digest(bundle) == bundle_sha,
                "the full installed profile is not the builder's actual selected bundle")
        report["installed_role_capsule"] = inspect_installed_role_capsule(installation)
        report["checks"]["complete_current_worker_roles_match_installed_capsule"] = True
        installation_details = {"entry": str(entry), "entry_sha256": digest(entry),
            "profile": str(bundle), "profile_sha256": bundle_sha,
            "descriptor_sha256": digest(installation / "evaluate-full-worker.json"),
            "package_sha256": args.expected_package_sha256}
        worker_command = [str(entry), "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
            "--installation-manifest", "--native-helpers-manifest", str(bundle),
            "--expected-native-helpers-sha256", bundle_sha]
        installed = subprocess.run(worker_command, cwd=hepta, env=env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        (output / "installation.stdout.json").write_bytes(installed.stdout)
        (output / "installation.stderr.log").write_bytes(installed.stderr)
        require(installed.returncode == 0, "real worker rejected the installed native helper")
        pins = json.loads(installed.stdout)
        require(pins["native_helpers_sha256"] == bundle_sha, "installation omitted selected helper")
        require(pins["catalog_sha256"] == digest(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
                == digest(runtime_source / "src/mcp/hia_tool_catalog.json"),
                "Runtime and Hepta do not share exactly the same catalog bytes")
        report["installation"] = pins
        report["cold_report_sha256"] = sha256(cold_bytes).hexdigest()
        report["native_installation"] = installation_details
        report["checks"]["common_catalog_and_native_installation"] = True
        save()

        ssh = (DisposableSSH(private, output, env) if operator_helpers is None else
               operator_helpers.OperatorLoopbackSSH(private, output, env,
                   identity=operator_identity, reader=_native_inputs.read_regular))
        if operator_helpers is not None:
            ssh.capture(runtime)
            ssh.capture(Path(__file__).absolute())
            ssh.capture(Path(operator_helpers.__file__).absolute())
        ssh.start()
        config = {"state_dir": str(private / "controller-state"),
            "controller_workspace_roots": [str(output)],
            "hosts": {"loopback": {
                "execution_mode": "operator", "ssh_target": ssh.target,
                "platform": "linux", "remote_state_dir": str(private / "owner-state"),
                "allow_execute": True, "allow_write": True, "allow_job_network": True,
                "allow_detached_fallback": False,
                "allowed_read_path_prefixes": [str(hepta), str(output), str(private),
                                                str(Path(sys.executable).parent), "/usr/bin"],
                "allowed_write_path_prefixes": [str(private), str(output)]}},
            "hia_worker": {"host": "loopback", "python_executable": str(entry),
                "working_directory": str(hepta), "state_root": str(state_root),
                "artifact_roots": [str(inputs)], **pins,
                "native_helpers_manifest": str(bundle),
                "timeout_seconds": 120, "memory_max_bytes": 1073741824}}
        config_path = output / "runtime-config.json"
        template_path = output / "unbound-runtime-config.json"
        write_json(template_path, config)
        require(bind_provider(installation, template_path, config_path) == config_path,
                "installed provider binder returned a different destination")
        bound_config = json.loads(config_path.read_bytes())
        require(bound_config == config and json.loads(template_path.read_bytes()) == config,
                "installed provider binding changed the reviewed host policy or input config")
        report["checks"]["actual_installed_provider_binding_preserves_host_policy"] = True
        consumer = Consumer(
            [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--consumer",
             "--hepta", str(hepta), "--bundle", str(bundle), "--bundle-sha256", bundle_sha,
             "--state-root", str(state_root), "--artifact-root", str(inputs),
             "--import-cache", str(private / "consumer-import-cache")],
            cwd=hepta, env=ssh.env, output=output, journal=journal)
        probe = consumer.result("probe")
        require(probe == {"u64_max": 18446744073709551615, "u64_overflow": None,
                          "lowercase_digest": True, "uppercase_digest": False,
                          "installation": pins}, "native identity byte guards did not execute as specified")
        report["native_identity_probe"] = probe
        report["checks"]["actual_identity_image_accept_and_reject"] = True
        transport = open_transport(config_path)
        listing = transport.list_tools()
        report["tools_list"] = listing
        sys.path.insert(0, str(runtime_source / "deploy"))
        from hia_mcp_catalog import freeze, verify_native
        verify_native(listing)
        frozen_contract = json.loads(
            (runtime_source / "deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes())
        require(frozen_contract == freeze(), "frozen HIA family contract differs from registered tools")
        report["checks"]["actual_tools_list_and_frozen_family_contract_match"] = True
        catalog_path = hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
        expected_tools = {tool["name"] for tool in json.loads(catalog_path.read_bytes())["tools"]}
        require(expected_tools <= {tool["name"] for tool in listing}, "MCP omitted registered HIA tools")
        lease_evidence = {}

        def qualified_call(tool, arguments):
            if tool != "hia_rollback":
                return checked_call(tool, arguments)
            lease = consumer.result("acquire", slot=arguments["target_slot"])
            require(lease["generation"] == arguments["expected_current"]["generation"],
                    "consumer did not pin the currently adopted generation")
            before = consumer.result("invoke", lease=lease)
            invocation_matches(before, lease)
            response = checked_call(tool, arguments)
            require(response["status"] == "completed", "MCP rollback was not completed")
            retained = consumer.result("invoke", lease=lease)
            invocation_matches(retained, lease)
            following = consumer.result("acquire", slot=arguments["target_slot"])
            require(following["generation"] == arguments["retained_generation"]
                    and following["artifact"] != lease["artifact"],
                    "new lease did not observe the retained baseline after rollback")
            after = consumer.result("invoke", lease=following)
            invocation_matches(after, following)
            released = consumer.result("release", lease=lease)
            following_released = consumer.result("release", lease=following)
            require(released["released"] is True and following_released["released"] is True,
                    "consumer lease release was not durable")
            refused = consumer.call("invoke", lease=lease)
            require(refused.get("ok") is False
                    and refused.get("error", {}).get("code") == "E_HIA_LEASE",
                    "released lease remained callable")
            lease_evidence.update(before=before, retained_after_rollback=retained,
                                  following_generation=after, released=released,
                                  released_lease_refusal=refused)
            report["lease_consumption"] = lease_evidence
            save()
            return response

        client = ToolClient(qualified_call, catalog_path=catalog_path,
                            journal=lambda event: record(journal, event))
        campaign = campaign_binding("installed-worker-" + args.expected_runtime_source[:12]
                                    + "-" + args.expected_hepta_source[:12])
        report["campaign"] = campaign
        session = Session(client, prefix=campaign["request_prefix"])
        report["scenario"] = scripted_loop(session, target_slot=campaign["target_slot"])
        require(len(lease_evidence) > 0, "scripted qualification did not exercise a consumer lease")
        report["checks"]["eleven_tool_scripted_loop"] = True
        report["checks"]["native_lease_survives_rollback_and_release_refuses"] = True
        supported_proofs = [row["response"]["result"] for row in client.records
                            if row["tool"] == "hia_verify" and row.get("response", {}).get("status") == "completed"]
        require(bool(supported_proofs), "supported scalar lifecycle omitted its real proof reports")
        for proof in supported_proofs:
            require_native_checker(proof, bundle_sha)
        report["checks"]["supported_scalar_proofs_use_actual_native_checker"] = True
        report["v9_word_cases"] = run_v9_word_cases(client, Session, campaign["request_prefix"], bundle_sha)
        report["checks"]["explicit_v9_word_lowering_outside_current_proof_profile_and_v8_refusals"] = True
        save()

        original = next(row for row in client.records if row["tool"] == "hia_artifact"
                        and row.get("response", {}).get("status") == "completed")
        ids_before = job_ids(transport, journal)
        owner_key = "hia-agent-" + sha256(encoded(
            {"tool": original["tool"], "key": original["arguments"]["request_key"]})).hexdigest()
        records = [json.loads(path.read_bytes())
                   for path in (private / "controller-state" / "jobs").glob("*.json")]
        matching = [row for row in records if row.get("idempotency_key") == owner_key]
        require(len(matching) == 1, "original mutation must have one durable owner record")
        owner = matching[0]
        require(owner["id"] in ids_before, "MCP inventory omitted the original operation")
        report["original_operation"] = owner
        retained_output = generic_call(transport, "process_read",
            {"host": "loopback", "job_id": owner["id"], "limit": 16384}, journal)
        require(retained_output.get("job_id") == owner["id"]
                and retained_output.get("stdout", {}).get("eof") is True
                and retained_output["stdout"].get("offset") == 0,
                "original worker report was not retained completely")
        retained_report = json.loads(bytes.fromhex(retained_output["stdout"]["bytes_hex"]))
        expected_profile_sha = sha256(encoded(config["hia_worker"])).hexdigest()
        bound_request = {"schema": "hia-agent-worker-request-v1", "tool": original["tool"],
                         "arguments": original["arguments"], "profile_sha256": expected_profile_sha,
                         "catalog_sha256": pins["catalog_sha256"]}
        expected_request_sha = sha256(encoded(bound_request)).hexdigest()
        require(retained_report.get("schema") == "hia-agent-worker-report-v1"
                and retained_report.get("complete") is True
                and retained_report.get("request_sha256") == expected_request_sha
                and retained_report.get("profile_sha256") == expected_profile_sha
                and retained_report.get("tool") == original["tool"]
                and retained_report.get("response") == original["response"]
                and all(retained_report.get(key) == value for key, value in pins.items()),
                "retained worker report lost its original request, profile or native-image binding")
        report["retained_original_worker_report"] = retained_report
        report["checks"]["actual_request_profile_and_helper_bound_report_retained"] = True
        close_transport()
        transport = open_transport(config_path)
        replay = checked_call(original["tool"], original["arguments"])
        require(replay == original["response"], "restart replay changed the original domain response")
        require(job_ids(transport, journal) == ids_before, "restart replay launched a second job")
        observation = generic_call(transport, "process_status",
            {"host": "loopback", "job_id": owner["id"]}, journal)
        require(observation.get("job_id") == owner["id"]
                and observation.get("state") == "succeeded"
                and observation.get("exit_code") == 0
                and observation.get("terminal_publication_confirmed") is True,
                "the original completed job lacks a bound terminal owner observation")
        report["old_operation_observation"] = observation
        report["replayed_response"] = replay
        report["checks"]["restart_exact_replay_without_new_job"] = True
        report["checks"]["old_operation_observed_through_native_owner"] = True
        save()

        close_transport()
        wrong = copy.deepcopy(config)
        wrong["hia_worker"]["native_helpers_sha256"] = "0" * 64 if bundle_sha != "0" * 64 else "1" * 64
        wrong_path = output / "wrong-native-pin-config.json"
        write_json(wrong_path, wrong)
        transport = open_transport(wrong_path)
        wrong_arguments = {"section": "manifest"}
        unknown = checked_call("hia_describe", wrong_arguments)
        require(unknown.get("status") == "unknown"
                and unknown.get("error", {}).get("retry_action") == "observe_original"
                and isinstance(unknown.get("operation", {}).get("job_id"), str),
                "wrong helper pin must retain an UNKNOWN original operation")
        unknown_ids = job_ids(transport, journal)
        repeated = checked_call("hia_describe", wrong_arguments)
        require(repeated.get("operation") == unknown["operation"]
                and repeated.get("status") == "unknown"
                and job_ids(transport, journal) == unknown_ids,
                "same failed request launched another job or lost UNKNOWN")
        close_transport()
        transport = open_transport(wrong_path)
        after_restart = checked_call("hia_describe", wrong_arguments)
        require(after_restart.get("operation") == unknown["operation"]
                and after_restart.get("status") == "unknown"
                and job_ids(transport, journal) == unknown_ids,
                "UNKNOWN operation identity changed across runtime restart")
        failed_observation = generic_call(transport, "process_status",
            {"host": "loopback", "job_id": unknown["operation"]["job_id"]}, journal)
        require(failed_observation.get("job_id") == unknown["operation"]["job_id"]
                and failed_observation.get("state") == "failed"
                and failed_observation.get("exit_code") == 2
                and failed_observation.get("terminal_publication_confirmed") is True,
                "wrong-pin failure lacks a confirmed original worker exit")
        failed_output = generic_call(transport, "process_read",
            {"host": "loopback", "job_id": unknown["operation"]["job_id"], "limit": 16384},
            journal)
        report["wrong_pin_original_failure"] = {"response": unknown,
            "repeat": repeated, "after_restart": after_restart,
            "owner_status": failed_observation, "owner_output": failed_output}
        report["checks"]["wrong_pin_unknown_keeps_original_job_across_restart"] = True
        report["sources_after"] = {
            "runtime": source_identity(runtime_source, args.expected_runtime_source),
            "hepta": source_identity(hepta, args.expected_hepta_source)}
        require(report["sources_after"] == report["sources"], "candidate source identity drifted")
        report["checks"]["fixed_candidate_source_preserved"] = True
        require(digest(entry) == installation_details["entry_sha256"]
                and digest(bundle) == bundle_sha
                and digest(package) == args.expected_package_sha256,
                "installed entry, selected bundle or source package changed during qualification")
        report["checks"]["installed_entry_bundle_and_package_preserved"] = True
        report["installed_role_capsule_after"] = inspect_installed_role_capsule(installation)
        require(report["installed_role_capsule_after"] == report["installed_role_capsule"],
                "complete installed Worker role inventory changed during qualification")
        report["checks"]["complete_installed_worker_roles_preserved"] = True
        cold_inputs.unchanged()
        _, report["cold_source_binding_after"] = admit_installed_cold_compiler(
            hepta, args.cold_report, args.expected_hepta_source)
        require(report["cold_source_binding_after"] == report["cold_source_binding"],
                "native cold generations or source binding changed during qualification")
        report["checks"]["native_cold_inputs_and_source_preserved"] = True
        report["scope"]["observed_native_worker_tool_lifecycle"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = {"type": type(exc).__name__, "message": str(exc),
                           "traceback": traceback.format_exc()}
    finally:
        # On an interrupted scenario, reconcile only this fresh controller's
        # original job IDs. Cancellation observations never turn HOLD into PASS.
        if report["status"] != "PASS" and transport is not None:
            try:
                cleanup_jobs = job_ids(transport, journal)
                for job_id in cleanup_jobs:
                    status = generic_call(transport, "process_status",
                        {"host": "loopback", "job_id": job_id}, journal)
                    if status.get("terminal_publication_confirmed") is not True:
                        generic_call(transport, "process_cancel",
                            {"host": "loopback", "job_id": job_id}, journal)
                        observed = generic_call(transport, "process_wait",
                            {"host": "loopback", "job_id": job_id, "timeout_seconds": 30}, journal)
                        if observed.get("terminal_publication_confirmed") is not True:
                            cleanup_errors.append("original job termination unconfirmed: " + job_id)
                report["cleanup_original_job_ids"] = cleanup_jobs

                failed_jobs = {
                    row["response"]["operation"]["job_id"]
                    for row in (client.records if client is not None else [])
                    if row.get("response", {}).get("status") == "unknown"
                    and isinstance(row.get("response", {}).get("operation"), dict)
                    and row["response"]["operation"].get("host") == "loopback"
                    and isinstance(row["response"]["operation"].get("job_id"), str)
                }
                report["failed_worker_outputs"] = []
                for job_id in sorted(failed_jobs):
                    require(job_id in cleanup_jobs, "failed report named a foreign owner operation")
                    report["failed_worker_outputs"].append(
                        retain_failed_worker_output(transport, job_id, output, journal))
            except Exception as exc:
                cleanup_errors.append("original job reconciliation: " + str(exc))
        if consumer is not None:
            try:
                consumer.close()
            except Exception as exc:
                cleanup_errors.append("consumer: " + str(exc))
        try:
            close_transport()
        except Exception as exc:
            cleanup_errors.append("MCP: " + str(exc))
        if ssh is not None:
            try:
                cleanup_errors.extend(ssh.close())
            except Exception as exc:
                cleanup_errors.append("SSH: " + str(exc))
        report["cleanup_errors"] = cleanup_errors
        if cleanup_errors:
            report["status"] = "HOLD"
        save()
        journal.close()
    print(json.dumps({"status": report["status"], "output": str(output / "report.json"),
                      "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--consumer":
        consumer_main(sys.argv[2:])
    else:
        raise SystemExit(main())
