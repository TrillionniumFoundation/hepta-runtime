#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the frozen OpenSSH proxy's help/usage on pipes and real Linux PTYs."""
import argparse
from contextlib import ExitStack
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import runpy
import struct
import subprocess
import sys
import termios

support = runpy.run_path(str(Path(__file__).with_name("qualify_ssh_proxy_fdpass.py")))
demand, sha = support["demand"], support["sha"]


def read_pty(master):
    chunks = []
    while True:
        try:
            data = os.read(master, 4096)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            break
        if not data:
            break
        chunks.append(data)
    return b"".join(chunks)


def invoke(command, environment, terminals):
    with ExitStack() as cleanup:
        endpoints = []
        for width in terminals:
            if width is None:
                endpoints.append((None, subprocess.PIPE))
            else:
                master, slave = pty.openpty()
                cleanup.callback(os.close, master)
                terminal = cleanup.enter_context(os.fdopen(slave, "wb", buffering=0))
                endpoints.append((master, terminal))
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("4H", 24, width, 0, 0))
        with subprocess.Popen(command, env=environment, stdin=subprocess.DEVNULL,
                              stdout=endpoints[0][1], stderr=endpoints[1][1]) as child:
            try:
                outputs = child.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate()
                raise
        wires = []
        for out, (master, terminal) in zip(outputs, endpoints, strict=True):
            if master is None:
                wires.append(out)
            else:
                terminal.close()
                wires.append(read_pty(master))
        return child.returncode, *wires, child.pid


def cases():
    for width in range(1, 165):
        yield f"pipe-plain-{width}", ("--help",), {"COLUMNS": str(width)}, (None, None), 0
        yield f"pipe-color-{width}", ("--help",), {"COLUMNS": str(width), "FORCE_COLOR": "1"}, (None, None), 0
    for columns in ("0", "-10", "invalid", "+1_00", "\u00a0٤٤\u2003", "9" * 100, "9" * 4301):
        yield f"env-width-{len(columns)}-{ord(columns[0])}", ("--help",), {"COLUMNS": columns}, (62, None), 0
    envs = {
        "pty-auto": {},
        "pty-term-dumb": {"TERM": "dumb"},
        "pty-empty-no-color": {"NO_COLOR": ""},
        "pty-nonempty-no-color": {"NO_COLOR": "0"},
        "force-overrides-term": {"FORCE_COLOR": "0", "TERM": "dumb"},
        "no-over-force": {"NO_COLOR": "1", "FORCE_COLOR": "1"},
        "python-over-no": {"PYTHON_COLORS": "1", "NO_COLOR": "1"},
        "python-over-force": {"PYTHON_COLORS": "0", "FORCE_COLOR": "1"},
    }
    for name, settings in envs.items():
        yield name + "-help", ("--help",), settings, (68, None), 0
        yield name + "-error", ("--p",), settings, (68, None), 2
    yield "both-terminals", ("--port=not-an-int",), {}, (51, 113), 2
    yield "stderr-tty-only", ("--inventory",), {}, (None, 52), 2
    yield "stdout-zero-window", ("--port=bad",), {}, (0, None), 2
    yield "stderr-tty-pipe-force", ("--help",), {"FORCE_COLOR": "1"}, (None, 63), 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("capsule", "original", "evidence"):
        parser.add_argument(f"--{key}", required=True, type=Path)
    args = parser.parse_args()
    capsule, original = args.capsule.resolve(strict=True), args.original.resolve(strict=True)
    out = args.evidence.resolve()
    out.mkdir(mode=0o700)
    demand(sha(original) == support["fixture"]["ORIGINAL"], "the frozen original is required")
    records, failures = {}, []
    for name, options, settings, terminals, expected in cases():
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "TERM": "xterm-256color", **settings}
        arms = {}
        for arm, prefix in (("original", [sys.executable, str(original)]), ("native", [str(capsule)])):
            command = [*prefix, *options]
            stem = out / f"{name}-{arm}"
            stem.with_suffix(".argv.json").write_text(json.dumps({"argv": command,
                "environment": env, "tty_columns": terminals}, indent=2) + "\n")
            rc, stdout, stderr, pid = invoke(command, env, terminals)
            stem.with_suffix(".stdout").write_bytes(stdout)
            stem.with_suffix(".stderr").write_bytes(stderr)
            stem.with_suffix(".exit").write_text(f"{rc}\n")
            stem.with_suffix(".pid").write_text(f"{pid}\n")
            arms[arm] = rc, stdout, stderr
        exact = arms["original"] == arms["native"] and arms["original"][0] == expected
        if not exact:
            failures.append(name)
        records[name] = {"original_exit": arms["original"][0], "native_exit": arms["native"][0],
                         "equal_stdout": arms["original"][1] == arms["native"][1],
                         "equal_stderr": arms["original"][2] == arms["native"][2],
                         "exact": exact}
    (out / "RESULT.json").write_text(json.dumps({"status": "FAIL" if failures else "PASS",
        "original_sha256": sha(original), "capsule_sha256": sha(capsule),
        "cases": records, "failures": failures}, indent=2) + "\n")
    demand(not failures, "terminal output differs: " + ", ".join(failures))
    print(f"PASS: {len(records)} exact Linux terminal help or command-error controls")


if __name__ == "__main__":
    main()
