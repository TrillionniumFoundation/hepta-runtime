#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise the real public ELF and its installed configuration error paths.

This is an entry qualification, not the SSH/installed-controller success gate.
The original public transport and its 60-second bounds are used unchanged.
Retained tools are compared with the exact reproduced original public ELF.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_observation_public import Guard, pin, write, load

ENC = lambda value: json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
T = "tests/hia_native/public_process_observation/"


def fds(pid):
    root = Path("/proc") / str(pid) / "fd"
    return sorted((p.name, os.readlink(p)) for p in root.iterdir())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.runtime = args.runtime.resolve(strict=True)
    args.build = args.build.resolve(strict=True)
    args.output = args.output.absolute()
    args.output.mkdir()
    guard, sessions, closed = Guard(), [], set()
    started = time.monotonic()
    report = dict(schema="hepta.runtime.observation-public-entry.v1", status="FAIL", cases=[],
        actual_public_elf_executed=True, private_ffi_substitution=False,
        installed_controller_qualified=False, physical_ssh_qualified=False,
        whole_runtime_qualified=False, old_stack_removal_qualified=False,
        original_public_transport_unchanged=True, original_request_timeout_seconds=60)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode
        guard.capture(Path(sys.executable).resolve(strict=True))
        guard.capture(Path(__file__))
        guard.capture(args.runtime / (T + "build_observation_public.py"))
        assert guard.capture(Path(__file__)) == guard.capture(args.runtime / (T + Path(__file__).name))
        construction = json.loads(guard.capture(args.build / "RESULT.json"))
        assert construction["schema"] == "hepta.runtime.observation-public-construction.v4"
        assert construction["status"] == "PASS" and construction["all_inputs_terminal_reread"]
        assert construction["original_full_public_replay_byte_exact"]
        for name, row in construction["qualification_inputs"].items():
            guard.capture(Path(name), row)
        binary = Path(construction["binary"])
        guard.capture(binary, construction["binary_identity"])
        original_build = json.loads(guard.capture(Path(construction["original_build"]) / "BUILD.json",
            construction["original_build_identity"]))
        original = Path(original_build["elf"])
        guard.capture(original, dict(bytes=original_build["elf_bytes"], sha256=original_build["elf_sha256"]))
        transport = load(args.runtime / "tests/hia_native/runtime_mcp_public_capture.py", "observation_entry_transport", guard)
        cases = load(args.runtime / "tests/hia_native/public_registry_cases.py", "observation_entry_cases", guard)
        state = args.output / "state"
        (state / "jobs").mkdir(parents=True, mode=0o700)
        state.chmod(0o700)
        config = args.output / "runtime-config.json"
        config.write_bytes(ENC(dict(state_dir=str(state), hosts={
            "rog": dict(ssh_target="rog-ts", remote_state_dir="/remote"),
            "desktop": dict(ssh_target="desktop-ts", remote_state_dir="/remote")})))
        config.chmod(0o600)
        guard.capture(config)
        ident = 1

        def passed(label, **facts):
            report["cases"].append(dict(case=label, passed=True, **facts))
            print("PUBLIC_OBSERVATION_ENTRY_PASS", label, flush=True)

        def start(label, path, config_path):
            session = transport.Public(args.output / label, path, args.output, config_path)
            sessions.append(session)
            raw = session.exchange(cases.initialize("2025-06-18") + b"\n")[0]
            response = json.loads(raw)
            assert response["id"] == 0 and "result" in response, response
            session.exchange(ENC(dict(jsonrpc="2.0", method="notifications/initialized")) + b"\n", expected=0)
            return session

        def close(session):
            row = session.close()
            closed.add(session)
            assert row["exit_code"] == 0 and not row["unconsumed_stdout_bytes"]
            return row

        def call(session, tool, params, request_id=None):
            nonlocal ident
            if request_id is None:
                request_id = ident
                ident += 1
            raw = params if isinstance(params, bytes) else ENC(params)
            response = session.exchange(cases.tool(tool, raw, ident=request_id) + b"\n")[0]
            value = json.loads(response)
            assert value["id"] == request_id, value
            return value, response

        def business(value, expected):
            assert "error" not in value, value
            assert value["result"]["isError"] is True, value
            assert value["result"]["content"] == [dict(type="text", text=expected)], value

        disabled = start("disabled", binary, None)
        for tool in ("process_read", "process_status"):
            response, raw = call(disabled, tool, dict(host="rog", job_id="job-01"))
            business(response, "runtime tools are disabled; start with --runtime-config <file>")
            passed(tool + "-disabled", response=pin(raw))
        close(disabled)
        prior = start("retained-original", original, config)
        old_catalog = prior.exchange(cases.request("tools/list", ident=9000) + b"\n")[0]
        retained = (
            ("host_list", {}), ("process_list", {}),
            ("service_status", dict(host="missing", services=["example.service"]))
        )
        old_responses = [call(prior, tool, params, i) for i, (tool, params) in enumerate(retained, 9100)]
        # The actual public process exclusively owns its state-directory lock.
        # Compare sequential processes against the same complete fixture.
        close(prior)
        current = start("new-observation", binary, config)
        new_catalog = current.exchange(cases.request("tools/list", ident=9000) + b"\n")[0]
        assert new_catalog == old_catalog
        names = [row["name"] for row in json.loads(new_catalog)["result"]["tools"]]
        assert names.count("process_read") == names.count("process_status") == 1
        passed("complete-original-catalog-byte-equal", response=pin(new_catalog), tools=len(names))
        for i, (tool, params) in enumerate(retained, 9100):
            old, old_raw = old_responses[i - 9100]
            new, new_raw = call(current, tool, params, i)
            assert new_raw == old_raw, (tool, old, new)
            passed("retained-" + tool + "-byte-equal", response=pin(new_raw))
        for tool in ("process_read", "process_status"):
            value, raw = call(current, tool, dict(host="rog", job_id="../bad"))
            business(value, "invalid job id `../bad`")
            passed(tool + "-invalid-id", response=pin(raw))
            value, raw = call(current, tool, dict(host="rog", job_id="job-01"))
            business(value, "unknown or invalid durable job `job-01`")
            passed(tool + "-missing-record", response=pin(raw))
        baseline = fds(current.process.pid)
        for i in range(4):
            tool = "process_read" if i % 2 == 0 else "process_status"
            value, raw = call(current, tool, dict(host="rog", job_id="job-01"))
            business(value, "unknown or invalid durable job `job-01`")
            assert fds(current.process.pid) == baseline
            passed(tool + "-repeat-no-owned-fd-leak-" + str(i), response=pin(raw))
        for tool, params, expected in (
            ("process_status", b'{"host":"rog","job_id":"job-01","limit":0}', "unknown field `limit`, expected `host` or `job_id`"),
            ("process_read", b'{"host":42,"job_id":"job-01"}', "invalid type: integer `42`, expected a string"),
            ("process_status", b'{"host":"rog","job_id":null}', "invalid type: null, expected a string")
        ):
            value, raw = call(current, tool, params)
            assert value["error"]["code"] == -32602 and expected in value["error"]["message"], value
            assert fds(current.process.pid) == baseline
            passed(tool + "-typed-error-" + str(ident), response=pin(raw))
        close(current)
        assert not list((state / "jobs").iterdir())
        guard.tree(args.output)
        guard.recheck()
        report.update(status="PASS", construction=pin(guard.capture(args.build / "RESULT.json")),
            actual_binary=pin(guard.capture(binary)), original_binary=pin(guard.capture(original)),
            entry_and_rejection_routes_qualified=True, observation_success_qualified=False,
            captured_sessions=[session.receipt for session in sessions],
            qualification_inputs=guard.items, all_inputs_terminal_reread=True)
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
