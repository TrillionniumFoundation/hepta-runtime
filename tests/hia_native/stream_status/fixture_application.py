# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A bounded real fixture application with 63 live worker children."""
import json
import os
import sys

release_read, release_write = os.pipe()
workers = []
for _ in range(63):
    pid = os.fork()
    if pid == 0:
        os.close(release_write)
        for fd in (0, 1, 2):
            os.close(fd)
        try:
            os.read(release_read, 1)
        finally:
            os._exit(0)
    workers.append(pid)
os.close(release_read)
try:
    print(json.dumps({"leader": os.getpid(), "workers": workers}), flush=True)
    instruction = sys.stdin.buffer.readline()
    sys.stdout.buffer.write(b"live-output:" + instruction)
    sys.stdout.buffer.flush()
    sys.stderr.buffer.write(b"live-stderr\n")
    sys.stderr.buffer.flush()
finally:
    os.close(release_write)
    for pid in workers:
        os.waitpid(pid, 0)
assert instruction == b"63-workers\n"
