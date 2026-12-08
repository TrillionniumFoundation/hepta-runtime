#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the actual public observation ELF against installed localhost HIA roles.

The original public transport, Rust completion oracle and bound remote READ
oracle remain intact. All fixture state belongs to this fresh output directory;
the ordinary installed controller, config and role files are read only.
"""
import argparse
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback
from types import ModuleType, SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_observation_public import Guard, pin, write, load

T = "tests/hia_native/public_process_observation/"
ENC = lambda value: json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
TRANSPORT = {"bytes": 8290, "sha256": "77072c41eaa187d6dcec0fbd1ad98cf8e0bce827dcab506b72781478ba9a7c1a"}
READ_QUALIFIER = {"bytes": 15285, "sha256": "2cd909281d259ffd22730dbec04702e264094b51ed0d431ee14284c38f67f3c9"}
STATUS_QUALIFIER = {"bytes": 25556, "sha256": "b4a273340032370f8bdaa38cab5dfb753d0b86897b5ff3218ad7c779dc8dcf1f"}
FINISH_QUALIFIER = {"bytes": 19772, "sha256": "cfc2a131a819cc7ac56303e216f83f98ea2e6b7d98e9bed71dd315a1d7dcc12c"}


def transport_module(path, output, guard):
    old = guard.capture(path, TRANSPORT)
    changes = (
        (b"expected_stderr=b''):", b"expected_stderr=b'', controller_manifest=None, controller_sha256=None):"),
        (b"        self.cwd = str(cwd)\n", b"        if controller_manifest is not None:\n"
         b"            assert config is not None and isinstance(controller_sha256, str) and len(controller_sha256) == 64\n"
         b"            self.command += ['--hia-controller-manifest', str(controller_manifest), '--hia-controller-sha256', controller_sha256]\n"
         b"        else:\n            assert controller_sha256 is None\n        self.cwd = str(cwd)\n"),
    )
    new = old
    for before, after in changes:
        assert new.count(before) == 1
        new = new.replace(before, after, 1)
    restored = new
    for before, after in reversed(changes):
        assert restored.count(after) == 1
        restored = restored.replace(after, before, 1)
    assert restored == old
    target = output / "public-installed-transport.py"
    target.write_bytes(new)
    guard.capture(target)
    module = ModuleType("original_public_installed_transport")
    module.__file__ = str(target)
    exec(compile(new, str(target), "exec"), module.__dict__)
    module.ENVIRONMENT = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    return module, dict(original=pin(old), derived=pin(new), complete_inverse=True,
        edits=[dict(before=a.decode(), after=b.decode()) for a, b in changes],
        original_transport_deadlines_unchanged=True, environment=module.ENVIRONMENT)


def original_functions(raw, names, output, guard):
    """Retain full original nested fixture bodies, without importing a gate."""
    text = raw.decode()
    tree = ast.parse(text)
    selected, scope = {}, dict(Path=Path, os=os, json=json, hashlib=hashlib)
    for name in names:
        nodes = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == name]
        assert len(nodes) == 1 and not nodes[0].decorator_list, name
        source = ast.get_source_segment(text, nodes[0])
        selected[name] = source
    source = "\n\n".join(selected.values()) + "\n"
    path = output / ("original-" + names[0] + "-functions.py")
    path.write_text(source)
    guard.capture(path)
    exec(compile(source, str(path), "exec"), scope)
    return scope, {name: pin(value.encode()) for name, value in selected.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "hepta", "installed-config", "controller-manifest", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    for name in vars(args):
        if name != "output":
            setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    args.output.mkdir(mode=0o700)
    guard, sessions, closed = Guard(), [], set()
    original_inputs = None
    started = time.monotonic()
    report = dict(schema="hepta.runtime.observation-public-installed.v1", status="FAIL", cases=[],
        actual_public_elf_executed=False, actual_installed_controller=False,
        actual_ssh_qualified=False, public_native_read_qualified=False,
        public_native_status_qualified=False, pool_qualified=False,
        legacy_routes_qualified=False, whole_runtime_qualified=False, old_stack_removal_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode
        guard.capture(Path(sys.executable).resolve(strict=True))
        guard.capture(Path(__file__))
        guard.capture(args.runtime / (T + "build_observation_public.py"))
        assert guard.capture(Path(__file__)) == guard.capture(args.runtime / (T + Path(__file__).name))
        construction = json.loads(guard.capture(args.build / "RESULT.json"))
        assert construction["status"] == "PASS" and construction["all_inputs_terminal_reread"]
        assert construction["schema"] == "hepta.runtime.observation-public-construction.v2"
        for name, expected in construction["qualification_inputs"].items():
            guard.capture(Path(name), expected)
        binary = Path(construction["binary"])
        guard.capture(binary, construction["binary_identity"])
        installed_config = json.loads(guard.capture(args.installed_config))
        manifest_raw = guard.capture(args.controller_manifest)
        manifest_sha = pin(manifest_raw)["sha256"]
        manifest = json.loads(manifest_raw)
        assert manifest["schema"] == "hepta.hia.mcp.controller.v26"
        assert set(manifest["files"]) == {
            "HIA_AGENT_NATIVE_TOOL_CATALOG.json", "hia-agent-job-terminal-receipt",
            "hia-agent-mcp-catalog", "hia-agent-mcp-input-schema", "hia-agent-mcp-negotiation",
            "hia-agent-mcp-proof-schema", "hia-agent-mcp-reply", "hia-agent-mcp-request",
            "hia-agent-mcp-response-schema", "hia-agent-mcp-terminal", "hia-agent-mcp-uri",
            "hia-job-cancel", "hia-job-entry", "hia-job-launch", "hia-job-observation",
            "hia-job-receipt", "hia-job-submit", "hia-job-supervisor", "hia-worker-prepare"}
        role_root = args.controller_manifest.parent
        for name, expected in manifest["files"].items():
            assert Path(name).name == name and name not in (".", "..")
            assert pin(guard.capture(role_root / name))["sha256"] == expected
        host_base = installed_config["hosts"]["public_native"]
        assert host_base["ssh_target"] == "localhost" and host_base["execution_mode"] == "operator"
        for role in host_base["native_jobs"].values():
            path = Path(role["executable"])
            assert path.parent == role_root and role["sha256"] == manifest["files"][path.name]
            assert pin(guard.capture(path))["sha256"] == role["sha256"]
        guard.capture(Path("/usr/bin/ssh").resolve(strict=True))
        guard.capture(Path("/usr/bin/python3").resolve(strict=True))
        transport, report["transport"] = transport_module(
            args.runtime / "tests/hia_native/runtime_mcp_public_capture.py", args.output, guard)
        cases = load(args.runtime / "tests/hia_native/public_registry_cases.py", "installed_public_cases", guard)
        finish_raw = guard.capture(args.runtime / (T + "qualify_observation_finish.py"), FINISH_QUALIFIER)
        for name in (T + "finish_support.py", T + "qualify_helper_process.py", T + "qualify_completion.py",
                     T + "qualify_binding.py", "authoring/public_process_v1/author_helper_process.py",
                     "authoring/public_publication_v1/source_support.py"):
            guard.capture(args.runtime / name)
        finish = load(args.runtime / (T + "qualify_observation_finish.py"), "installed_public_finish_oracle", guard)
        oracle_root = args.output / "completion-oracle"
        oracle_root.mkdir()
        oracle, _, original_inputs, report["completion_oracle"] = finish.oracle(
            SimpleNamespace(runtime=args.runtime, output=oracle_root), guard)
        guard.capture(oracle)
        # These are the exact unchanged normal fixture bodies and bound code.
        read_raw = guard.capture(args.hepta / "tools/qualify_hia_job_observation.py", READ_QUALIFIER)
        read_scope, report["read_fixture_source"] = original_functions(
            read_raw, ("fixture", "write_bytes", "write_json", "constant"), args.output, guard)
        status_raw = guard.capture(args.hepta / "tools/qualify_hia_job_observation_status.py", STATUS_QUALIFIER)
        status_scope, report["status_fixture_source"] = original_functions(
            status_raw, ("identity", "fixture", "terminal"), args.output, guard)
        status_scope.update(write_json=read_scope["write_json"], write_bytes=read_scope["write_bytes"])
        status_scope["FLAGS"] = ("hia_status_snapshot", "hia_status_terminal_facts", "hia_status_terminal_witness",
            "hia_status_native_receipt", "hia_status_lifecycle_facts", "hia_status_lifecycle_owner")
        status_scope["current_identity"] = status_scope["identity"](os.getpid())
        read_scope["output"] = status_scope["output"] = args.output
        jobs_source = guard.capture(args.runtime / "src/mcp/runtime/jobs.rs").decode()
        bound_read = "\n".join(read_scope["constant"](jobs_source, name)
            for name in ("PRIVATE_DIRECTORY_CODE", "BOUND_OBSERVATION_CODE", "READ_CODE"))
        bound_path = args.output / "original-bound-read.py"
        bound_path.write_text(bound_read)
        guard.capture(bound_path)
        sequence = 1

        def passed(label, **facts):
            report["cases"].append(dict(case=label, passed=True, **facts))
            print("PUBLIC_INSTALLED_PASS", label, flush=True)

        def prepare(root, job, query):
            state = root / "controller-state"
            (state / "jobs").mkdir(parents=True, mode=0o700)
            state.chmod(0o700)
            config = copy.deepcopy(installed_config)
            host = copy.deepcopy(host_base)
            host["remote_state_dir"] = str(job.parent.parent)
            # Retain the installed HIA worker's actual path authority.  The
            # fixture adds only its own private observation/state directory;
            # replacing these lists would invalidate the retained profile.
            for field, extra in (
                ("allowed_cwd_prefixes", [str(root)]),
                ("allowed_read_path_prefixes", [str(root), str(role_root), "/usr/bin", "/bin"]),
                ("allowed_write_path_prefixes", [str(root)]),
            ):
                original_roots = host.get(field, [])
                host[field] = list(dict.fromkeys([*original_roots, *extra]))
                assert all(value in host[field] for value in original_roots)
            config["hosts"] = {"public_native": host}
            config["state_dir"] = str(state)
            config["controller_workspace_roots"] = [str(root)]
            config_path = root / "runtime-config.json"
            read_scope["write_bytes"](config_path, ENC(config))
            guard.capture(config_path)
            record = dict(execution_mode="operator", system_jobctl=False,
                id=query["job_id"], host="public_native", ssh_target="localhost", unit=query["unit"],
                remote_job_dir=query["job_dir"], executable="/usr/bin/true", args=[], cwd=None,
                env_keys=[], created_unix_ms=1796400000000, idempotency_key="hia-agent-" + "d" * 64,
                request_fingerprint=int(query["request_digest"][:16], 16),
                request_digest=query["request_digest"], launch_state="launched", launch_error=None)
            record_path = state / "jobs" / (query["job_id"] + ".json")
            read_scope["write_bytes"](record_path, ENC(record))
            guard.capture(record_path)
            for path in sorted(job.iterdir()):
                guard.capture(path)
            session = transport.Public(root / "public", binary, root, config_path,
                controller_manifest=args.controller_manifest, controller_sha256=manifest_sha)
            sessions.append(session)
            report["actual_public_elf_executed"] = True
            response = json.loads(session.exchange(cases.initialize("2025-06-18") + b"\n")[0])
            assert response["id"] == 0 and "result" in response, response
            report["actual_installed_controller"] = True
            session.exchange(ENC(dict(jsonrpc="2.0", method="notifications/initialized")) + b"\n", expected=0)
            return session, state, record

        def call(session, tool, params):
            nonlocal sequence
            current = sequence
            sequence += 1
            raw = session.exchange(cases.tool(tool, ENC(params), ident=current) + b"\n")[0]
            value = json.loads(raw)
            assert value["id"] == current and "error" not in value, value
            assert value["result"].get("isError", False) is False, value
            content = value["result"]["content"]
            assert len(content) == 1 and content[0]["type"] == "text", value
            return content[0]["text"], json.loads(content[0]["text"]), raw

        def completion(label, state, record, raw_observation, actual_text, tool, expected_count):
            audit = state / "audit/events.jsonl"
            audit_raw = audit.read_bytes()
            audit_copy = args.output / (label + ".audit.jsonl")
            audit_copy.write_bytes(audit_raw)
            guard.capture(audit_copy)
            lines = audit_raw.splitlines(keepends=True)
            assert len(lines) == expected_count and all(line.endswith(b"\n") for line in lines)
            event = json.loads(lines[-1])
            assert type(event["at_unix_ms"]) is int
            row = dict(raw=raw_observation, recorded=True, tool=tool, time=event["at_unix_ms"],
                requested_host="public_native", requested_id=record["id"],
                stored_host=record["host"], stored_id=record["id"])
            want, = finish.rust(oracle, [row], args.output, label + "-rust-completion", guard)
            assert lines[-1] == want["event"].encode(), (event, want)
            assert actual_text == want["pretty"], (label, actual_text, want["pretty"])
            return dict(event=pin(lines[-1]), pretty=pin(actual_text.encode()), full_audit=pin(audit_raw))

        def close(session):
            receipt = session.close()
            closed.add(session)
            assert receipt["exit_code"] == 0 and not receipt["unconsumed_stdout_bytes"]
            return receipt

        root, job, query, request = read_scope["fixture"]("read", stdout=bytes(range(256)) * 160, stderr=b"error\n" + "中文😀\u0000".encode())
        session, state, record = prepare(root, job, query)
        reads = (("default", {}), ("pagination", dict(stdout_offset=31, stderr_offset=2, limit=79)),
                 ("zero", dict(limit=0)), ("clamped", dict(limit=65536)))
        for index, (label, options) in enumerate(reads, 1):
            request_query = dict(query, **options)
            request_query["limit"] = min(options.get("limit", 65536), 16384)
            expected = subprocess.run(["/usr/bin/python3", "-I", "-S", "-c", bound_read],
                input=ENC(request_query), capture_output=True, timeout=15, cwd=root, env={"PATH": "/usr/bin:/bin"})
            for stream in ("stdout", "stderr"):
                path = args.output / ("read-" + label + ".oracle." + stream)
                path.write_bytes(getattr(expected, stream))
                guard.capture(path)
            assert expected.returncode == 0 and not expected.stderr, (label, expected.returncode, expected.stderr)
            text, value, raw = call(session, "process_read", dict(host="public_native", job_id=query["job_id"], **options))
            assert value == dict(json.loads(expected.stdout), audit_recorded=True), (label, value, expected.stdout)
            facts = completion("read-" + label, state, record, expected.stdout.decode(), text, 1, index)
            passed("actual-ssh-read-" + label, response=pin(raw), **facts)
        close(session)
        report["public_native_read_qualified"] = True
        for label, terminal in (("running", False), ("terminal", True)):
            root, job, query, request, started_value = status_scope["fixture"]("status-" + label)
            if terminal:
                status_scope["terminal"](job, query, request)
            session, state, record = prepare(root, job, query)
            text, value, raw = call(session, "process_status", dict(host="public_native", job_id=query["job_id"]))
            assert value["job_id"] == query["job_id"] and value["audit_recorded"] is True, value
            assert value["state"] == ("succeeded" if terminal else "running"), value
            if terminal:
                assert value["exit_code"] == 0 and value["output_complete"] is True and value["output_durable"] is True, value
            # Full status policy already has its independent complete Rust loop
            # oracle; this gate establishes its actual installed/SSH endpoint.
            observed = dict(value)
            del observed["audit_recorded"]
            facts = completion("status-" + label, state, record, ENC(observed).decode(), text, 2, 1)
            passed("actual-ssh-status-" + label, response=pin(raw), **facts)
            close(session)
        report["public_native_status_qualified"] = True
        original_inputs.recheck()
        report["original_completion_inputs"] = dict(inputs=original_inputs.identities(),
            absent_paths=sorted(map(str, original_inputs.missing)))
        guard.tree(args.output)
        guard.recheck()
        report.update(status="PASS", actual_ssh_qualified=True, all_inputs_terminal_reread=True,
            binary=construction["binary_identity"], installed_manifest=pin(manifest_raw),
            sessions=[session.receipt for session in sessions], qualification_inputs=guard.items,
            status_endpoint_expectations_scope="running/confirmed terminal; complete Rust loop is separately qualified")
    except BaseException:
        report["traceback"] = traceback.format_exc()
        raise
    finally:
        cleanup = []
        for session in sessions:
            if session not in closed:
                try:
                    cleanup.append(session.close(failed=True))
                except BaseException:
                    cleanup.append(dict(error=traceback.format_exc()))
        report.update(failure_cleanup=cleanup, elapsed_seconds=time.monotonic()-started,
                      qualification_inputs=guard.items)
        write(args.output / "RESULT.json", report)
        print(json.dumps(dict(status=report["status"], cases=len(report["cases"]),
            elapsed_seconds=report["elapsed_seconds"])), flush=True)


if __name__ == "__main__":
    main()
