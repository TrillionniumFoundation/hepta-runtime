#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe fixed hosted ARM objects through real Runtime MCP and loopback SSH.

No generated object is linked, loaded or executed. No native helper or selfhost
is selected. This separate test requires a disposable GitHub-hosted runner.
"""
from __future__ import annotations

import argparse
import copy
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import traceback

CORE_PATH = "examples/hia_portable_scalar_xor_v2/fresh_agent.core.hepta"
CORE_SHA256 = "5d2a4740f61d881aa90e4cbbaea25cecb60281242da9ef50ab22c33cc91cab00"
TARGETS = {
    "macos-arm64-scalar-xor-object-hosted-v2": {
        "target": "arm64-apple-macos13", "format": "MACHO64",
        "profile": "hepta.hia.program.macos-arm64-scalar-xor-object-hosted.v2",
        "object_bytes": 534,
        "object_sha256": "cb47300e5fef74fa084494a406399e12c206ca250d17d2a7203d67aa384fbe4c",
    },
    "android-arm64-scalar-xor-object-hosted-v2": {
        "target": "aarch64-linux-android", "format": "ELF64",
        "profile": "hepta.hia.program.android-arm64-scalar-xor-object-hosted.v2",
        "object_bytes": 872,
        "object_sha256": "997937db914723c40e1d5bde39fdd40cc6889b27ace659fb681c0af2e0d727ad",
    },
}
PIN_FIELDS = ("worker_sha256", "backend_sha256", "catalog_sha256")
UNSUPPORTED = "canonical_lowering_unsupported"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def write_json(path, value):
    with Path(path).open("w", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def tracked_bytes(root, expected_commit):
    actual = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    require(re.fullmatch(r"[0-9a-f]{40}", expected_commit) is not None
            and actual == expected_commit, "source commit differs from the selected candidate")
    raw = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), "ls-tree", "-r", "-z", "HEAD"])
    files = {}
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        metadata, name = entry.split(b"\t", 1)
        mode, kind, blob = metadata.split(b" ")
        require(kind == b"blob" and mode in (b"100644", b"100755"),
                "qualification source must contain tracked regular files")
        relative = name.decode("utf-8")
        path = root / relative
        require(path.is_file() and not path.is_symlink(), "source file is missing or linked: " + relative)
        content = path.read_bytes()
        actual_blob = sha1(b"blob " + str(len(content)).encode() + b"\0" + content).hexdigest()
        require(actual_blob == blob.decode(), "source bytes differ from Git: " + relative)
        require(bool(path.stat().st_mode & 0o111) == (mode == b"100755"),
                "source executable mode differs from Git: " + relative)
        files[relative] = {"bytes": len(content), "mode": mode.decode(),
                           "git_blob": actual_blob, "sha256": sha256(content).hexdigest()}
    tree = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), "rev-parse", "HEAD^{tree}"], text=True).strip()
    return {"commit": actual, "tree": tree, "files": files}


def load_helpers(runtime_source):
    # tracked_bytes admitted this source before any repository import.
    # Its main/native/cold/consumer entry points are never invoked here.
    path = runtime_source / "tests/hia_native_helper_mcp_integration.py"
    spec = importlib.util.spec_from_file_location("hia_object_transport_helpers", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--runtime-source", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--allow-disposable-sshd", action="store_true")
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True,
            "object transport qualification requires Python -I -B")
    require(args.allow_disposable_sshd and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "an explicitly authorized disposable GitHub-hosted runner is required")
    require(sys.platform == "linux" and os.uname().machine == "x86_64",
            "this qualification uses a Linux x86-64 hosted worker")
    os.umask(0o077)
    runtime, runtime_source, hepta = (args.runtime.resolve(), args.runtime_source.resolve(),
                                    args.hepta.resolve())
    require(Path(__file__).resolve()
            == runtime_source / "tests/hia_hosted_object_mcp_integration.py",
            "qualification client must be the admitted Runtime source")
    require(runtime == runtime_source / "target/debug/hepta-runtime",
            "qualification must use the workflow's exact Runtime build")
    output = args.output.resolve()
    require(output.is_relative_to(Path(os.environ["RUNNER_TEMP"]).resolve()),
            "evidence must be inside this runner's temporary directory")
    output.mkdir(mode=0o700)
    private = output.with_name(output.name + ".private")
    private.mkdir(mode=0o700)
    report = {
        "schema": "hepta.runtime.hia-hosted-object-mcp-integration.v1",
        "status": "STARTED", "checks": {}, "targets": {}, "transport_sessions": [],
        "scope": {
            "transport": "actual_stdio_mcp_over_existing_owner_and_loopback_openssh",
            "generated_objects_linked": False, "generated_objects_loaded": False,
            "generated_objects_executed": False, "arm_machine_refinement_proved": False,
            "native_helpers_selected": False, "selfhost_selected": False,
            "production_deployed": False, "fresh_model_learning_qualified": False,
            "historical_hardware_evidence_reissued": False,
        },
    }
    started = time.monotonic_ns()
    journal = (output / "calls.jsonl").open("xb")
    common = ssh = transport = client = None
    snapshots = None
    cleanup_errors = []
    active_config = None

    def save():
        report["elapsed_ns"] = str(time.monotonic_ns() - started)
        write_json(output / "report.json", report)

    def close_transport():
        nonlocal transport
        if transport is not None:
            report["transport_sessions"].append({
                "config": str(active_config), "initialize": transport.initialized,
                "protocol": transport.protocol_records, "stderr": transport.stderr()})
            transport.close()
            transport = None
            save()

    def check_import_sources():
        require([common.source_import_inventory(root) for root in (hepta, runtime_source)]
                == report["python_source_imports"], "Python import source changed during qualification")

    def open_transport(config_path):
        nonlocal transport, active_config
        require(transport is None, "close the original transport before switching profiles")
        check_import_sources()
        from tools.hia_agent_native_transport import MCPStdio
        active_config = config_path
        transport = MCPStdio([str(runtime), "mcp", "--path", str(output),
                              "--runtime-config", str(config_path)],
                             cwd=runtime_source, env=ssh.env, timeout=180)

    def checked_call(tool, arguments):
        check_import_sources()
        response = transport.call(tool, arguments)
        check_import_sources()
        return response

    def rejected_before_dispatch(tool, arguments, schema, label):
        from jsonschema import Draft202012Validator
        Draft202012Validator(schema["inputSchema"]).validate(arguments)
        before = common.job_ids(transport, journal)
        common.record(journal, {"phase": "refusal_intent", "label": label,
                                "tool": tool, "arguments": arguments})
        response = transport.rpc("tools/call", {"name": tool, "arguments": arguments})
        common.record(journal, {"phase": "refusal_response", "label": label,
                                "tool": tool, "response": response})
        from tools.hia_agent_native_transport import MCPStdio
        domain = MCPStdio._domain_result(response)
        Draft202012Validator(schema["outputSchema"]).validate(domain)
        expected_request_id = "hia_" + sha256(encoded({
            "tool": tool, "arguments": arguments})).hexdigest()
        require(domain["status"] == "rejected"
                and domain["request_id"] == expected_request_id
                and domain["error"]["code"] == "HIA_ADMISSION_REFUSED"
                and domain["error"]["phase"] == "runtime_admission",
                "Runtime returned an unrelated response for " + label)
        require(common.job_ids(transport, journal) == before, "refused selection created a new job")
        return {"raw_mcp_result": response, "domain_response": domain}

    def rejected_owner_conflict(tool, arguments, schema, label, controller_root):
        from jsonschema import Draft202012Validator
        Draft202012Validator(schema["inputSchema"]).validate(arguments)
        key = "hia-agent-" + sha256(encoded({
            "tool": tool, "key": arguments["request_key"]})).hexdigest()
        identity_fields = ("id", "host", "idempotency_key", "request_digest",
                           "request_fingerprint", "ssh_target", "unit", "remote_job_dir")

        def original_binding():
            owners = [json.loads(path.read_bytes()) for path in
                      (controller_root / "jobs").glob("*.json")]
            matched = [row for row in owners if row.get("idempotency_key") == key]
            require(len(matched) == 1, "conflict control needs one retained original owner")
            owner = {field: matched[0][field] for field in identity_fields}
            require(re.fullmatch(r"[0-9a-f]{64}", owner["request_digest"]) is not None,
                    "original owner has no exact request digest")
            return owner

        before = common.job_ids(transport, journal)
        binding_before = original_binding()
        common.record(journal, {"phase": "owner_conflict_intent", "label": label,
                                "tool": tool, "arguments": arguments,
                                "original_binding": binding_before})
        protocol_count = len(transport.protocol_records)
        try:
            result = transport.rpc("tools/call", {"name": tool, "arguments": arguments})
        except Exception as exc:
            from tools.hia_agent_native_transport import QualificationFailure
            if type(exc) is not QualificationFailure:
                raise
            require(len(transport.protocol_records) > protocol_count,
                    "transport failure is not an observed owner conflict")
            frame = transport.protocol_records[-1]
            require(frame["request"]["id"] == transport.counter
                    and frame["request"]["method"] == "tools/call"
                    and frame["request"]["params"] == {"name": tool, "arguments": arguments}
                    and frame["response"].get("id") == transport.counter
                    and isinstance(frame["response"].get("error"), dict),
                    "unrelated or incomplete RPC failure is not an owner conflict")
            observation = {"kind": "jsonrpc_error", "error_type": type(exc).__name__,
                           "message": str(exc), "protocol": frame}
        else:
            require(result.get("isError") is True,
                    "changed profile did not produce an owner conflict")
            observation = {"kind": "mcp_tool_error", "raw_mcp_result": result}
        expected = "idempotency key \x60" + key + "\x60 is already bound to a different request"
        require(expected in json.dumps(observation, ensure_ascii=False),
                "unrelated tool failure is not the retained-owner digest conflict")
        binding_after = original_binding()
        require(binding_after == binding_before
                and common.job_ids(transport, journal) == before,
                "profile conflict changed or replaced the original owner")
        observation["original_binding"] = binding_before
        observation["original_binding_sha256"] = sha256(encoded(binding_before)).hexdigest()
        common.record(journal, {"phase": "owner_conflict_response",
                                "label": label, "observation": observation})
        return observation

    def installation(target, directory):
        command = [sys.executable, "-B", "-E", "-s", "-m",
                   "hepta.hia_agent_worker", "--installation-manifest"]
        if target is not None:
            command.extend(["--hosted-object-target", target])
        result = subprocess.run(command, cwd=hepta, env=environment,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        (directory / "installation.stdout.json").write_bytes(result.stdout)
        (directory / "installation.stderr.log").write_bytes(result.stderr)
        require(result.returncode == 0, "selected worker installation manifest failed")
        pins = json.loads(result.stdout)
        require(set(pins) == set(PIN_FIELDS), "object-only installation included another producer selection")
        require(all(isinstance(pins[field], str)
                    and re.fullmatch(r"[0-9a-f]{64}", pins[field]) for field in PIN_FIELDS),
                "installation pins are not exact SHA256 values")
        require(pins["catalog_sha256"] == report["catalog_sha256"],
                "worker and Runtime catalogs differ")
        return pins

    try:
        save()
        snapshots = {
            "runtime": tracked_bytes(runtime_source, args.expected_runtime_source),
            "hepta": tracked_bytes(hepta, args.expected_hepta_source),
        }
        write_json(output / "source-before.json", snapshots)
        report["sources"] = {key: {field: snapshot[field] for field in ("commit", "tree")}
                             for key, snapshot in snapshots.items()}
        report["runtime_binary_sha256"] = sha256(runtime.read_bytes()).hexdigest()
        report["client_sha256"] = sha256(Path(__file__).read_bytes()).hexdigest()
        report["python"] = {"executable": sys.executable, "version": sys.version}
        core_bytes = (hepta / CORE_PATH).read_bytes()
        require(len(core_bytes) == 637 and sha256(core_bytes).hexdigest() == CORE_SHA256,
                "shared portable Core differs from its retained source")
        core = json.loads(core_bytes)
        (output / "portable.core.hepta").write_bytes(core_bytes)
        common = load_helpers(runtime_source)
        report["python_source_imports"] = common.prepare_source_imports(
            [hepta, runtime_source], private / "qualification-import-cache")
        sys.path.insert(0, str(hepta))
        from tools.hia_agent_native_qualification import ToolClient, Session
        catalog_path = hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
        catalog_bytes = catalog_path.read_bytes()
        require(catalog_bytes == (runtime_source / "src/mcp/hia_tool_catalog.json").read_bytes(),
                "source catalogs are not byte-identical")
        report["catalog_sha256"] = sha256(catalog_bytes).hexdigest()
        catalog = {item["name"]: item for item in json.loads(catalog_bytes)["tools"]}
        require(len(catalog) == 11, "the fixed HIA tool family changed")
        environment = common.clean_environment()
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        default_directory = output / "default-installation"
        default_directory.mkdir()
        default_pins = installation(None, default_directory)
        installations = {}
        for target in TARGETS:
            directory = output / target
            directory.mkdir()
            installations[target] = installation(target, directory)
        require(len({pins["backend_sha256"] for pins in
                     [default_pins, *installations.values()]}) == 3,
                "default and both ARM selections must have distinct backend identities")
        require(len({pins["worker_sha256"] for pins in
                     [default_pins, *installations.values()]}) == 1,
                "the same installed source must have one worker inventory")
        report["installations"] = {"default": default_pins, **installations}
        ssh = common.DisposableSSH(private, output, environment)
        ssh.start()
        workload = {"schema": "hepta.hia.agent.workload.v1", "cases": [
            {"function": "hia_audit_transform", "arguments": [x],
             "expected": {"status": "returned", "values": [((x ^ 90) + 17) & 255]}}
            for x in range(256)], "warmup_iterations": 0, "repetitions": 1}

        for index, (target, expected) in enumerate(TARGETS.items()):
            report["active_target"] = target
            report["targets"][target] = {"status": "STARTED"}
            save()
            directory = output / target
            case_private = private / target
            case_private.mkdir()
            inputs = directory / "inputs"
            inputs.mkdir()
            pins = installations[target]
            config = {
                "state_dir": str(case_private / "controller-state"),
                "controller_workspace_roots": [str(output)],
                "hosts": {"loopback": {
                    "execution_mode": "operator", "ssh_target": ssh.target, "platform": "linux",
                    "remote_state_dir": str(case_private / "owner-state"),
                    "allow_execute": True, "allow_write": True, "allow_job_network": True,
                    "allow_detached_fallback": False,
                    "allowed_read_path_prefixes": [str(hepta), str(output), str(private),
                                                  str(Path(sys.executable).parent), "/usr/bin"],
                    "allowed_write_path_prefixes": [str(private), str(output)],
                }},
                "hia_worker": {
                    "host": "loopback", "python_executable": sys.executable,
                    "working_directory": str(hepta), "state_root": str(case_private / "worker-state"),
                    "artifact_roots": [str(inputs)], **pins, "hosted_object_target": target,
                    "timeout_seconds": 120, "memory_max_bytes": 1073741824,
                },
            }
            config_path = directory / "runtime-config.json"
            write_json(config_path, config)
            open_transport(config_path)
            listing = transport.list_tools()
            write_json(directory / "tools-list.json", listing)
            sys.path.insert(0, str(runtime_source / "deploy"))
            from hia_mcp_catalog import freeze, verify_native
            verify_native(listing)
            require(freeze() == json.loads(
                (runtime_source / "deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes()),
                "frozen tool family differs from the actual registered catalog")
            client = ToolClient(checked_call, catalog_path=catalog_path,
                                journal=lambda event: common.record(journal, event))
            session = Session(client, prefix="hosted-arm-object-" + str(index))
            backend = session.read_json(session.manifest["profile_manifests"]["backend"])
            target_profile = session.read_json(session.manifest["profile_manifests"]["target"])
            validation = session.read_json(session.manifest["profile_manifests"]["validation"])
            require(backend.get("hosted_object_target") == target
                    and all(backend.get(field) == expected[field] for field in ("target", "format", "profile"))
                    and backend.get("output_kinds") == ["object"]
                    and backend.get("codegen_kinds") == ["canonical"],
                    "discovery lost its fixed hosted object target")
            require(target_profile.get("triple") == expected["target"]
                    and target_profile.get("isa") == "aarch64"
                    and target_profile.get("target_hardware_observed") is False
                    and target_profile.get("context_is_execution_authority") is False,
                    "target discovery claimed execution or the wrong ISA")
            require(validation["independent_native_refinement"].get("available") is False,
                    "ARM discovery claimed an independent native proof")
            session.freeze(workload)
            candidate = session.import_program(core_bytes.decode("utf-8"))
            captures = [row for row in client.records if row["tool"] == "hia_artifact"
                        and row["arguments"].get("source") == {
                            "kind": "utf8", "text": core_bytes.decode("utf-8")}
                        and row.get("response", {}).get("status") == "completed"]
            require(len(captures) == 1, "portable Core did not have one exact-byte capture")
            source_artifact = captures[0]["response"]["result"]["artifact"]
            require(source_artifact["sha256"] == CORE_SHA256,
                    "portable Core capture changed the original 637 input bytes")
            imports = [row for row in client.records if row["tool"] == "hia_candidate"
                       and row.get("response", {}).get("result", {}).get("candidate") == candidate]
            require(len(imports) == 1 and imports[0]["arguments"]["change"] == {
                "kind": "import", "format": "core-json", "source": source_artifact},
                "candidate import was not bound to the exact portable Core capture")
            inspected = client.result("hia_inspect", session.arguments(
                mutable=False, program=candidate, view="summary"))
            session.read_json(inspected["view_artifact"])
            admission = session.verify(candidate)
            require(len(admission["checks"]) == 1
                    and admission["checks"][0]["claim"] == "core_admission"
                    and admission["checks"][0]["status"] == "proved",
                    "the shared portable Core was not admitted")
            emitted = session.emit(candidate, kind="object",
                                   receipts=[admission["verification_receipt"]])
            require(emitted["codegen_backend"] == "hia-direct"
                    and emitted["linker_used"] is False
                    and emitted["native_execution_observed"] is False
                    and emitted["adopted"] is False
                    and not any(field in emitted for field in
                                ("delivery_profile", "selfhost_delivery_profile")),
                    "object emission escaped its authority boundary")
            data = session.read(emitted["native_artifact"])
            object_sha = sha256(data).hexdigest()
            require(len(data) == expected["object_bytes"] and object_sha == expected["object_sha256"],
                    "MCP object bytes differ from the retained portable-object control")
            (directory / "mcp-object.bin").write_bytes(data)
            build = session.read_json(emitted["build_receipt"])
            native = build["native_build"]
            require(all(build[field] == value for field, value in {
                "context": session.context, "candidate": candidate,
                "native_artifact": emitted["native_artifact"], "backend_profile": session.backend,
                "target_profile": session.profiles["target"], "hosted_object_target": target,
            }.items()), "build receipt changed the exact admitted request bindings")
            require(native.get("schema") == "hepta.hia.agent.hosted-object-build.v1"
                    and native.get("hosted_object_target") == target
                    and native.get("target") == expected["target"]
                    and native.get("profile") == expected["profile"]
                    and native.get("kind") == "object"
                    and native.get("commands") == []
                    and native.get("foreign_buffer_exports") == []
                    and native["machine_plan_sha256"] is None
                    and native.get("object_sha256") == native.get("artifact_sha256") == object_sha
                    and session.read(native["object_artifact"]) == data,
                    "build receipt did not bind the canonical hosted object")
            write_json(directory / "build-receipt.json", build)
            encoded_check = session.encoding(candidate, emitted)
            encoding_check = encoded_check["checks"][0]
            require(encoding_check["status"] == "proved"
                    and encoding_check["claim"] == "encoding_check"
                    and encoding_check["checker"]["method"] == "complete_native_rederivation"
                    and encoding_check["global_safety_proved"] is False
                    and encoding_check["execution_authority_granted"] is False,
                    "same-producer encoding comparison changed its claim or authority")
            encoding_evidence = session.read_json(encoding_check["evidence_artifact"])
            rebuilt = encoding_evidence["native_build"]
            require(encoding_evidence.get("method") == "complete_native_rederivation"
                    and encoding_evidence.get("actual_sha256") == object_sha
                    and encoding_evidence.get("rederived_sha256") == object_sha
                    and encoding_evidence.get("bytes_equal") is True
                    and encoding_evidence.get("object_identity_equal") is True
                    and encoding_evidence.get("object_bytes_equal") is True
                    and rebuilt.get("hosted_object_target") == target
                    and rebuilt.get("target") == expected["target"]
                    and rebuilt.get("profile") == expected["profile"]
                    and rebuilt.get("object_sha256") == object_sha,
                    "encoding evidence lost the actual rederived object or selected producer")
            write_json(directory / "encoding-evidence.json", encoding_evidence)
            subject = {"kind": "native_artifact", "backend_profile": session.backend,
                       "native_artifact": emitted["native_artifact"],
                       "build_receipt": emitted["build_receipt"]}
            proof = session.verify(candidate, subject=subject, claims=["lowering_refinement"])
            require(len(proof["checks"]) == 1 and proof["subject"] == subject,
                    "native refinement response changed the requested subject")
            check = proof["checks"][0]
            require(check["status"] == "unsupported"
                    and check["checker"]["method"] == UNSUPPORTED
                    and check["checker"]["solver"] is None
                    and check["checker"]["auxiliary_checker_sha256"] is None
                    and check["global_safety_proved"] is False
                    and check["execution_authority_granted"] is False,
                    "unproved ARM refinement acquired a proof or execution claim")
            evidence = session.read_json(check["evidence_artifact"])
            binding = evidence["artifact_binding"]
            require(evidence.get("method") == UNSUPPORTED
                    and evidence.get("outcome") == "unsupported"
                    and evidence.get("hosted_object_target") == target
                    and evidence.get("target") == expected["target"]
                    and evidence.get("profile") == expected["profile"]
                    and evidence.get("context") == session.context
                    and evidence.get("target_profile") == session.profiles["target"]
                    and evidence.get("backend_profile") == session.backend
                    and evidence["solver"] is None and evidence["validation"] is None
                    and evidence["queries"] == [] and bool(evidence.get("reason"))
                    and binding["native_artifact"] == emitted["native_artifact"]
                    and binding["build_receipt"] == emitted["build_receipt"]
                    and binding["object_artifact"] == native["object_artifact"]
                    and binding["object_sha256"] == binding["final_image_sha256"] == object_sha
                    and binding["candidate_core_sha256"] == check["subject"]["candidate_core_sha256"]
                    and binding["output_kind"] == "object"
                    and binding["foreign_buffer_exports"] == [],
                    "unsupported evidence lost its actual object binding or falsely named a checker")
            write_json(directory / "lowering-unsupported-evidence.json", evidence)
            core_lowering = session.verify(candidate, subject={
                "kind": "canonical_lowering", "backend_profile": session.backend,
                "lowering_profile": session.profiles["lowering"]}, claims=["lowering_refinement"])
            core_check = core_lowering["checks"][0]
            require(core_check["status"] == "unsupported"
                    and core_check["checker"]["method"] == UNSUPPORTED
                    and core_check["checker"]["solver"] is None
                    and core_check["checker"]["auxiliary_checker_sha256"] is None,
                    "Core-only ARM lowering acquired an independent machine proof")
            receipts = [admission["verification_receipt"], encoded_check["verification_receipt"]]
            refused = {}
            refused["shared"] = rejected_before_dispatch("hia_emit", session.arguments(
                candidate=candidate, backend_profile=session.backend, output_kind="shared",
                codegen={"kind": "canonical", "lowering_profile": session.profiles["lowering"]},
                verification_receipts=receipts), catalog["hia_emit"], "ARM shared emission")
            refused["evaluate"] = rejected_before_dispatch("hia_evaluate", session.arguments(
                baseline_artifact=emitted["native_artifact"], candidate_artifact=emitted["native_artifact"],
                build_receipt=emitted["build_receipt"], verification_receipts=receipts),
                catalog["hia_evaluate"], "ARM evaluation")
            refused["adopt"] = rejected_before_dispatch("hia_adopt", session.arguments(
                target_slot="object-only", expected_current={"generation": "0", "epoch": "0"},
                candidate_artifact=emitted["native_artifact"],
                evaluation_receipt=admission["verification_receipt"], verification_receipts=receipts),
                catalog["hia_adopt"], "ARM slot adoption")
            refused["rollback"] = rejected_before_dispatch("hia_rollback", session.arguments(
                target_slot="object-only", expected_current={"generation": "0", "epoch": "0"},
                retained_generation="0", reason="Object-only transport refusal control"),
                catalog["hia_rollback"], "ARM slot rollback")
            original = next(row for row in client.records if row["tool"] == "hia_emit"
                            and row.get("response", {}).get("status") == "completed")
            ids_before = common.job_ids(transport, journal)
            owner_key = "hia-agent-" + sha256(encoded({
                "tool": original["tool"], "key": original["arguments"]["request_key"]})).hexdigest()
            owners = [json.loads(path.read_bytes())
                      for path in (case_private / "controller-state/jobs").glob("*.json")]
            matching = [owner for owner in owners if owner.get("idempotency_key") == owner_key]
            require(len(matching) == 1 and matching[0]["id"] in ids_before,
                    "completed object emission has no unique durable owner")
            owner = matching[0]
            retained = common.generic_call(transport, "process_read",
                {"host": "loopback", "job_id": owner["id"], "limit": 16384}, journal)
            require(retained.get("job_id") == owner["id"]
                    and retained.get("stdout", {}).get("eof") is True
                    and retained["stdout"].get("offset") == 0,
                    "original worker report is not complete")
            worker = json.loads(bytes.fromhex(retained["stdout"]["bytes_hex"]))
            profile_sha = sha256(encoded(config["hia_worker"])).hexdigest()
            request_sha = sha256(encoded({
                "schema": "hia-agent-worker-request-v1", "tool": original["tool"],
                "arguments": original["arguments"], "profile_sha256": profile_sha,
                "catalog_sha256": pins["catalog_sha256"]})).hexdigest()
            require(worker.get("schema") == "hia-agent-worker-report-v1"
                    and worker.get("complete") is True
                    and worker.get("request_sha256") == request_sha
                    and worker.get("profile_sha256") == profile_sha
                    and worker.get("response") == original["response"]
                    and all(worker.get(key) == value for key, value in pins.items()),
                    "durable report is not bound to this source, target profile and request")
            write_json(directory / "retained-worker-report.json", worker)
            close_transport()
            open_transport(config_path)
            require(checked_call(original["tool"], original["arguments"]) == original["response"]
                    and common.job_ids(transport, journal) == ids_before,
                    "restart replay changed the completed emission or created a second job")
            terminal = common.generic_call(transport, "process_status",
                {"host": "loopback", "job_id": owner["id"]}, journal)
            require(terminal.get("state") == "succeeded" and terminal.get("exit_code") == 0
                    and terminal.get("output_complete") is True
                    and terminal.get("output_durable") is True
                    and terminal.get("terminal_publication_confirmed") is True,
                    "original emission is not durably terminal")
            close_transport()
            other = next(value for value in TARGETS if value != target)
            for label, selection, selection_pins in (
                    ("other-arm", other, installations[other]), ("default", None, default_pins)):
                changed = copy.deepcopy(config)
                changed["hia_worker"].update(selection_pins)
                if selection is None:
                    changed["hia_worker"].pop("hosted_object_target")
                else:
                    changed["hia_worker"]["hosted_object_target"] = selection
                changed_path = directory / ("runtime-config-" + label + ".json")
                write_json(changed_path, changed)
                open_transport(changed_path)
                refused[label + "-replay"] = rejected_owner_conflict(
                    original["tool"], original["arguments"], catalog[original["tool"]],
                    "same owner under " + label + " selection", case_private / "controller-state")
                close_transport()
            # The reverse direction reserves only a UTF-8 artifact under the
            # default hosted producer; it emits and executes no Linux program.
            open_transport(directory / "runtime-config-default.json")
            default_client = ToolClient(checked_call, catalog_path=catalog_path,
                                        journal=lambda event: common.record(journal, event))
            default_session = Session(default_client, prefix="default-owner-control-" + str(index))
            default_arguments = default_session.arguments(context=False,
                artifact_profile=default_session.profiles["artifact"],
                source={"kind": "utf8", "text": "default-to-ARM owner binding control"})
            default_response = default_client.call("hia_artifact", default_arguments)
            close_transport()
            open_transport(config_path)
            refused["default-to-arm-replay"] = rejected_owner_conflict(
                "hia_artifact", default_arguments, catalog["hia_artifact"],
                "default owner under ARM selection", case_private / "controller-state")
            require(checked_call(original["tool"], original["arguments"]) == original["response"],
                    "cross-profile refusal damaged the original completed response")
            close_transport()
            report["targets"][target] = {
                "status": "PASS", "backend": backend, "target_profile": target_profile,
                "candidate": candidate, "core_source_sha256": CORE_SHA256,
                "exact_source_capture": source_artifact,
                "object_bytes": len(data), "object_sha256": object_sha,
                "build": emitted, "refinement": proof, "core_lowering": core_lowering,
                "refusals": refused, "original_owner": owner,
                "original_terminal_observation": terminal, "calls": client.records,
                "default_owner_control": {"response": default_response,
                                          "calls": default_client.records},
            }
            save()
        report["checks"] = {
            "both_fixed_targets_observed_through_actual_mcp_and_ssh": True,
            "source_and_full_catalog_bound": True,
            "both_exact_objects_match_retained_byte_controls": True,
            "same_producer_encoding_is_distinct_from_machine_refinement": True,
            "native_refinement_remains_unsupported_without_solver": True,
            "lifecycle_and_shared_requests_refused_before_dispatch": True,
            "restart_replay_retains_original_durable_owner": True,
            "cross_target_and_default_replay_refused_before_dispatch": True,
        }
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = {"type": type(exc).__name__, "message": str(exc),
                           "traceback": traceback.format_exc()}
        if client is not None:
            report["last_client_calls"] = client.records
    finally:
        try:
            close_transport()
        except Exception as exc:
            cleanup_errors.append("transport: " + type(exc).__name__ + ": " + str(exc))
        if ssh is not None:
            try:
                cleanup_errors.extend(ssh.close())
            except Exception as exc:
                cleanup_errors.append("SSH: " + type(exc).__name__ + ": " + str(exc))
        if snapshots is not None:
            try:
                after = {
                    "runtime": tracked_bytes(runtime_source, args.expected_runtime_source),
                    "hepta": tracked_bytes(hepta, args.expected_hepta_source),
                }
                write_json(output / "source-after.json", after)
                require(after == snapshots, "tracked source changed during qualification")
                report["checks"]["complete_tracked_source_unchanged"] = True
            except Exception as exc:
                cleanup_errors.append("source: " + type(exc).__name__ + ": " + str(exc))
        report["cleanup_errors"] = cleanup_errors
        if cleanup_errors:
            report["status"] = "HOLD"
        journal.close()
        save()
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "targets": {key: value["status"] for key, value in report["targets"].items()},
                      "cleanup_errors": cleanup_errors}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
