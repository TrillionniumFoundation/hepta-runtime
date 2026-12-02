# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Record actual build/control costs and preserve every failed public command."""
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

root = Path(__file__).resolve().parent
output = Path(sys.argv[1])
output.mkdir()
record = dict(schema="hepta.public-source-fixed-b-cell.commands.v1", commands=[],
    original_checkpoints=0, neural_derivatives=0, optimizer_calls=0, complete=False)
environment = dict(os.environ, CELL_REFERENCE_OUT=str(output / "PUBLIC_REFERENCE.json"), PYTHONDONTWRITEBYTECODE="1")
commands = [
    ("check", ["cargo", "+1.95.0", "check", "--locked", "--all-targets"]),
    ("clippy", ["cargo", "+1.95.0", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"]),
    ("eight-controls", ["cargo", "+1.95.0", "test", "--locked", "--release", "--", "--test-threads=1", "--nocapture"]),
    ("original-fraction", [sys.executable, "-B", str(root / "qualify.py"),
        str(output / "PUBLIC_REFERENCE.json"), str(output / "fraction")]),
]
try:
    for name, command in commands:
        started = time.monotonic()
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        with (output / (name + ".stdout")).open("xb") as stdout, (output / (name + ".stderr")).open("xb") as stderr:
            child = subprocess.run(command, cwd=root, env=environment, stdout=stdout, stderr=stderr, check=False)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        row = dict(name=name, command=command, exit_code=child.returncode,
            complete_waited_child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
            wall_seconds=time.monotonic()-started)
        record["commands"].append(row)
        print("CELL_COMMAND " + json.dumps(row, sort_keys=True), flush=True)
        for suffix in ("stdout", "stderr"):
            print((output / (name + "." + suffix)).read_text(errors="replace"), end="", flush=True)
        if child.returncode:
            raise RuntimeError("original command failed: " + name)
    record["complete"] = True
finally:
    record["artifacts"] = {}
    for path in sorted(output.rglob("*")):
        if path.is_file():
            raw = path.read_bytes()
            record["artifacts"][str(path.relative_to(output))] = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    with (output / "COMMAND_RESULT.json").open("x") as stream:
        json.dump(record, stream, sort_keys=True, indent=2)
        stream.write("\n")
    print("CELL_PUBLIC_COMMAND_RESULT " + json.dumps(record, sort_keys=True), flush=True)
