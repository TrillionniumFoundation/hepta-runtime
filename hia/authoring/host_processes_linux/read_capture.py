#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read completed native SSH captures and their actual original-child receipts.

This reader executes no application, command, signal or completed case again.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
CASES = ("real-helper-success", "real-helper-empty-page", "caller-drop-reap-join",
         "original-twenty-second-deadline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "execution", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    build = json.loads((args.build / "BUILD.json").read_bytes())
    capture = json.loads((args.execution / "report.json").read_bytes())
    assert capture["status"] == "NATIVE_CAPTURE_PASS"
    assert not capture["cleanup_errors"] and capture["account_configuration_unchanged"]
    assert capture["ssh_before"] == capture["ssh_after"] and capture["ephemeral_private_keys_removed"]
    assert build["executable"] == capture["inputs"]["executable"] == PIN(args.build / "capture-fixture")
    assert capture["inputs"]["qualifier"] == PIN(args.runtime / "authoring/host_processes_linux/qualify_capture.py")
    assert capture["inputs"]["original"] == PIN(args.runtime / "src/mcp/runtime/process_ops.py")
    for name, pin in build["inputs"].items():
        if "/" in name:
            assert PIN(args.runtime / name) == pin, name
    assert [row["name"] for row in capture["cases"]] == list(CASES)
    observed = []
    for row in capture["cases"]:
        case = args.execution / row["name"]
        assert row["passed"] and row["returncode"] == 0 and row["stderr"]["bytes"] == 0
        for key, name in (("request", "request.bin"), ("stdout", "stdout.bin"),
                          ("stderr", "stderr.bin"), ("trace", "native-exec.trace")):
            assert PIN(case / name) == row[key], (row["name"], key)
        lines = (case / "native-exec.trace").read_text().splitlines()
        execs = [line for line in lines if "execve(" in line or "execveat(" in line]
        assert len(execs) == 2 and all(line.endswith(" = 0") for line in execs), execs
        assert 'execve("' + str(args.build / "capture-fixture") + '"' in execs[0]
        ssh = re.fullmatch(r'(\d+)\s+execve\("/usr/bin/ssh", \["ssh",.* = 0', execs[1])
        assert ssh, execs[1]
        pid = int(ssh[1])
        waits = [line for line in lines if "wait4(" in line]
        parsed = [re.fullmatch(r'\d+\s+wait4\((\d+),.*\)\s+= (\d+)', line) for line in waits]
        assert all(parsed) and all(int(item[1]) == pid and int(item[2]) in (0, pid) for item in parsed), waits
        completed = [line for line, item in zip(waits, parsed) if int(item[2]) == pid]
        assert len(completed) == 1, completed
        signals = [line for line in lines if "kill(" in line]
        if row["name"] in CASES[:2]:
            assert not signals and "WEXITSTATUS(s) == 0" in completed[0]
        else:
            assert len(signals) == 1 and re.fullmatch(r'\d+\s+kill\(' + str(pid) + r', SIGKILL\)\s+= 0', signals[0])
            assert "WTERMSIG(s) == SIGKILL" in completed[0]
        namespace_path = args.execution / "private" / (row["name"] + ".namespace.json")
        namespace = json.loads(namespace_path.read_bytes())
        assert namespace["uid"] == namespace["euid"] != 0
        assert namespace["mount_namespace"] != namespace["original_namespace"]
        raw = (case / "stdout.bin").read_bytes()
        if row["name"] == CASES[2]:
            assert raw == b"" and row["elapsed_seconds"] < 10
        else:
            header = struct.unpack_from("<8Q", raw)
            assert raw[:8] == b"HPCPR001" and header[7] == 0
            assert len(raw) == 64 + header[5] + header[6]
            if row["name"] == CASES[3]:
                assert header[1:] == (1, 703, 0, 0, 0, 0, 0)
                assert 19.5 <= row["elapsed_seconds"] < 28
            else:
                assert header[1:5] == (0, 0, 0, 0) and header[6] == 0
                value = json.loads(raw[64:])
                if row["name"] == CASES[0]:
                    original = json.loads((args.execution / "original-response.json").read_bytes())
                    value["sampled_at_unix_ms"] = original["sampled_at_unix_ms"]
                    assert value == original
                else:
                    assert value["processes"] == [] and not value["has_more"] and value["next_after_pid"] == 0xFFFFFFFF
        events = [line for line in lines if "wait4(" not in line or not line.endswith(" = 0")]
        observed.append(dict(name=row["name"], source_trace=row["trace"], original_ssh_pid=pid,
            trace_lines=len(lines), pending_waits=len(waits)-1, successful_original_reaps=1,
            original_child_signals=len(signals), retained_events=events, namespace=namespace,
            namespace_source=PIN(namespace_path), elapsed_seconds=row["elapsed_seconds"]))
    server = json.loads((args.execution / "private/sshd-namespace.json").read_bytes())
    assert server["namespace"] != server["original_namespace"]
    assert server["public_tmp_unchanged"]
    assert not list((args.execution / "private/remote-tmp").iterdir()), "owned helper staging did not clean up"
    assert not (args.execution / "private/client_key").exists() and not (args.execution / "private/host_key").exists()
    report = dict(schema="hepta.runtime.host-processes-linux.capture-reader.v1", status="CAPTURE_READ_PASS",
        inputs={"reader": PIN(Path(__file__)), "build": PIN(args.build / "BUILD.json"),
                "execution": PIN(args.execution / "report.json")}, cases=observed,
        actual_ssh_children=4, successful_original_reaps=4, application_reexecuted=False,
        original_account_configuration_unchanged=True, owned_helper_staging_empty=True,
        public_route_qualified=False, production_activated=False)
    (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status=report["status"], original_reaps=4, output=str(out))))


if __name__ == "__main__":
    main()
