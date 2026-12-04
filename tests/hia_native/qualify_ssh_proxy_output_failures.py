#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare output failures and actual fd custody to the installed SSH selector."""
import argparse
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys

support = runpy.run_path(str(Path(__file__).with_name("qualify_ssh_proxy_fdpass.py")))
BANNER = support["BANNER"]


@contextmanager
def failed_output(fault):
    if fault == "full-device":
        with open("/dev/full", "wb", buffering=0) as device:
            yield device
        return

    read_end, write_end = os.pipe2(os.O_NONBLOCK if fault == "full-pipe" else 0)
    with os.fdopen(read_end, "rb", buffering=0) as reader, os.fdopen(write_end, "wb", buffering=0) as writer:
        if fault == "closed-pipe":
            reader.close()
        else:
            try:
                while True:
                    os.write(writer.fileno(), bytes(4096))
            except BlockingIOError:
                pass
        yield writer


def invoke(args, name, prefix, flags, inventory, peer, fault, target, absent=None, *, interrupt_send=False):
    stem = args.evidence / name
    if absent:
        setup = {"stdout": "exec 1>&-;", "stderr": "exec 2>&-;", "both": "exec 1>&- 2>&-;"}[absent]
        prefix = ["/bin/sh", "-c", setup + ' exec "$@"', "absent-stdio", *prefix]
    argv = [support["TRACE"], "--kill-on-exit", "-ff", "-e", "trace=connect,sendmsg,write,writev,execve",
            "-o", str(stem) + ".trace"]
    if interrupt_send:
        argv.extend(["-e", "inject=sendmsg:error=EINTR:when=1"])
    argv.extend([*prefix, "--inventory", str(inventory), "--peer", peer, *flags])
    stem.with_suffix(".argv.json").write_text(json.dumps(argv) + "\n")
    with ExitStack() as open_fd:
        stdout = stderr = subprocess.PIPE
        if target in ("stdout", "both"):
            stdout = open_fd.enter_context(failed_output(fault))
        if target in ("stderr", "both", "channel-stderr"):
            stderr = open_fd.enter_context(failed_output(fault))
        if target in ("channel", "channel-stderr", "channel-listening"):
            receiver, sender = socket.socketpair()
            open_fd.enter_context(receiver)
            open_fd.enter_context(sender)
            receiver.settimeout(4)
            if target == "channel":
                receiver.close()
            stdout = sender
        with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr) as child:
            stem.with_suffix(".pid").write_text(f"{child.pid}\n")
            try:
                output, errors = child.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate()
                raise
        received = 0
        if target in ("channel-stderr", "channel-listening"):
            sender.close()
            data, descriptors, ancillary_flags, _ = socket.recv_fds(receiver, 1, 2)
            try:
                assert not (ancillary_flags & socket.MSG_CTRUNC)
                assert data == (b"\0" if descriptors else b"")
                received = len(descriptors)
                if received:
                    with socket.socket(fileno=os.dup(descriptors[0])) as tcp:
                        tcp.settimeout(4)
                        with tcp.makefile("rb") as stream:
                            assert stream.read(len(BANNER)) == BANNER
                assert receiver.recv(1) == b""
            finally:
                for descriptor in descriptors:
                    os.close(descriptor)
    output = output or b""
    errors = errors or b""
    stem.with_suffix(".stdout").write_bytes(output)
    stem.with_suffix(".stderr").write_bytes(errors)
    stem.with_suffix(".exit").write_text(f"{child.returncode}\n")
    traces = sorted(args.evidence.glob(stem.name + ".trace.*"))
    assert traces, name
    lines = [line for trace in traces for line in trace.read_text().splitlines()]
    tcp = sum(line.startswith("connect(") and "sa_family=AF_INET" in line for line in lines)
    sends = [line for line in lines if line.startswith("sendmsg(") and "SCM_RIGHTS" in line]
    if interrupt_send:
        assert len(sends) == 2 and "= -1 EINTR" in sends[0] and "(INJECTED)" in sends[0], sends
        assert sends[1].endswith(" = 1"), sends
    return child.returncode, output, errors, tcp, len(sends), received


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capsule", type=Path, required=True)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    args.evidence.mkdir(mode=0o700)
    arms = {
        "original": [sys.executable, "-I", "-S", "-B", str(args.original)],
        "native": [str(args.capsule)],
    }
    expected_errors = {
        "closed-pipe": b"BrokenPipeError: [Errno 32] Broken pipe\n",
        "full-pipe": b"BlockingIOError: [Errno 11] write could not complete without blocking\n",
        "full-device": b"OSError: [Errno 28] No space left on device\n",
    }
    results = {}
    with support["server"]([(0, BANNER)]) as (port, _, _), \
         support["server"]([(0, b"SSH-1.5-Rejected\r\n")]) as (bad, _, _):
        endpoint = {"transport": "ethernet", "address": "127.0.0.1", "port": port}
        inventory = args.evidence / "loopback.json"
        warning = dict(endpoint, interface="hia_missing0", interface_policy="best_effort")
        inventory.write_text(json.dumps({"version": 1, "peers": {
            "two": {"endpoints": [endpoint, endpoint]},
            "wide": {"endpoints": [endpoint] * 16},
            "warning": {"endpoints": [warning, endpoint]},
            "miss": {"endpoints": [dict(endpoint, port=bad)]},
        }}) + "\n")

        def compare(name, fault, target, flags, peer, expected):
            for arm, prefix in arms.items():
                label = f"{name}-{fault}-{arm}"
                result = invoke(args, label, prefix, flags, inventory, peer, fault, target)
                assert result == expected, f"{label}: {result!r} != {expected!r}"
                results[label] = dict(zip(("exit", "tcp", "handoff_attempts", "received"),
                                          (result[0], *result[3:]), strict=True))

        for fault, diagnostic in expected_errors.items():
            flush = b"Exception ignored while flushing sys.stdout:\n" + diagnostic
            for name, flags, peer, dials in (
                ("help", ["--help"], "two", 0),
                ("show", ["--show"], "wide", 0),
                ("probe-hit", ["--probe"], "two", 1),
                ("probe-miss", ["--probe"], "miss", 1),
            ):
                compare(name, fault, "stdout", flags, peer, (120, b"", flush, dials, 0, 0))
            compare("help-both", fault, "both", ["--help"], "two", (120, b"", b"", 0, 0, 0))
            compare("usage-error", fault, "stderr", ["--unknown"], "two", (120, b"", b"", 0, 0, 0))
            compare("inventory-error", fault, "stderr", ["--show"], "absent", (120, b"", b"", 0, 0, 0))
            compare("verbose-pass", fault, "channel-stderr", ["--verbose"], "two", (120, b"", b"", 1, 0, 0))
            compare("interface-warning", fault, "channel-stderr", [], "warning", (120, b"", b"", 1, 0, 0))
            compare("quiet-pass", fault, "channel-stderr", [], "two", (0, b"", b"", 1, 1, 1))
        compare("handoff-disconnect", "closed-socket", "channel", [], "two",
                (2, b"", b'{"error": "[Errno 32] Broken pipe", "peer": "two"}\n', 1, 1, 0))

        for arm, program in arms.items():
            name = "handoff-interrupted-" + arm
            result = invoke(args, name, program, [], inventory, "two", None, "channel-listening",
                            interrupt_send=True)
            assert result == (0, b"", b"", 1, 2, 1), (name, result)
            results[name] = {"exit": 0, "tcp": 1, "handoff_attempts": 2, "received": 1}

        for name, absent, flags, peer, status, dials in (
            ("absent-help", "stdout", ["--help"], "two", 0, 0),
            ("absent-cli-usage", "stderr", ["--unknown"], "two", 2, 0),
            ("absent-show", "both", ["--show"], "two", 0, 0),
            ("absent-inventory-error", "stderr", ["--show"], "missing", 2, 0),
            ("absent-probe", "stdout", ["--probe"], "two", 0, 1),
        ):
            old = invoke(args, name + "-original", arms["original"], flags, inventory, peer, None, None, absent)
            new = invoke(args, name + "-native", arms["native"], flags, inventory, peer, None, None, absent)
            assert old == new and (new[0], *new[3:]) == (status, dials, 0, 0), name
            results[name] = {"exit": status, "tcp": dials, "original_wire_equal": True}

        # Missing stderr must never cause diagnostic text on the fd channel
        # or defer a required diagnostic until after a descriptor transfer.
        for name, flags, status, transfers in (
            ("absent-stderr-verbose", ["--verbose"], 120, 0),
            ("absent-stderr-quiet", [], 0, 1),
        ):
            result = invoke(args, name, arms["native"], flags, inventory, "two", None, "channel-listening", "stderr")
            assert result == (status, b"", b"", 1, transfers, transfers), name
            results[name] = {"exit": status, "tcp": 1, "handoff_attempts": transfers, "received": transfers}
    (args.evidence / "RESULT.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"{len(results)} Linux output and descriptor-custody controls passed")


if __name__ == "__main__":
    main()
