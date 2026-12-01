# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Only public process controls; no NumPy, model or numerical executable."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import time


def save(path, value):
    with Path(path).open("x") as stream:
        json.dump(value, stream, sort_keys=True); stream.write("\n")
        stream.flush(); os.fsync(stream.fileno())


def execute(config, study_protocol_sha256):
    raw = Path(config["study_protocol"]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != study_protocol_sha256:
        raise ValueError("public study pin")
    protocol = json.loads(raw)
    if protocol["scope"] != "PUBLIC_OWNER_ONLY_NO_NUMERICS" or protocol["status"] != "PUBLIC_CONTROL_ONLY":
        raise ValueError("public control only")
    root = Path(config["output"]); root.mkdir(mode=0o700)
    child = os.fork()
    if child == 0:
        if protocol["control"] == "timeout_descendant":
            while True:
                signal.pause()
        deadline = time.process_time() + 0.03
        while time.process_time() < deadline:
            pass
        os._exit(0)
    save(root / "PREFIX.json", dict(leader=os.getpid(), descendant=child,
        pgid=os.getpgrp(), scope=protocol["scope"], numerical_calls=0,
        descendant_pgid=os.getpgid(child), work_returned=True))
    if protocol["control"] == "timeout_descendant":
        while True:
            signal.pause()
    got, status, usage = os.wait4(child, 0)
    if got != child or not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError("public descendant wait")
    own = resource.getrusage(resource.RUSAGE_SELF)
    result = dict(schema="hepta.exp235.public-owner-result.v1", study_protocol_sha256=study_protocol_sha256,
        scope=protocol["scope"], complete_diagnostic=True, numerical_calls=0,
        child_waited_cpu=usage.ru_utime + usage.ru_stime,
        science_cpu_lower=own.ru_utime + own.ru_stime + usage.ru_utime + usage.ru_stime)
    save(root / "RESULT.json", result)
    return result
