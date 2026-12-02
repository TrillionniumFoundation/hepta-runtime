# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Only public process controls; no NumPy, model or numerical executable."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import signal
import sys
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
    if protocol["control"] == "normal_whole_cost":
        source = Path(config["source_root"]) / "native_once.py"
        spec = importlib.util.spec_from_file_location("_public_new_native_owner", source)
        native = importlib.util.module_from_spec(spec); spec.loader.exec_module(native)
        code = (b"import os,time,json,resource\nend=time.process_time()+0.03\n"
                b"while time.process_time()<end: pass\n"
                b"print(json.dumps(dict(pid=os.getpid(),pgid=os.getpgrp(),cpu=resource.getrlimit(resource.RLIMIT_CPU),fsize=resource.getrlimit(resource.RLIMIT_FSIZE),address=resource.getrlimit(resource.RLIMIT_AS))),flush=True)\n")
        receipt = native.native_once(sys.executable, code, root / "public_native",
            dict(scope=protocol["scope"], no_arithmetic_executable=True), wall_seconds=5)
        if receipt["complete"] is not True:
            raise RuntimeError("public new-native-helper process did not complete")
        observed = json.loads((root / "public_native/NATIVE.bin").read_bytes())
        if observed["cpu"] != [35,40] or observed["fsize"] != [16 << 20]*2 or observed["address"] != [512 << 20]*2:
            raise ValueError("new five-graph native resource profile")
        if resource.getrlimit(resource.RLIMIT_CPU) != (60,65) or resource.getrlimit(resource.RLIMIT_AS) != (1 << 30,1 << 30):
            raise ValueError("new scientific entry resource profile")
        source = Path(config["source_root"]) / "compare.py"
        spec = importlib.util.spec_from_file_location("_public_combined_frame_parser",source)
        comparator = importlib.util.module_from_spec(spec); spec.loader.exec_module(comparator)
        import struct
        payload = b'{"public_manufactured_frame":true}'
        frame = b"RCG235V2"+bytes([1])+struct.pack("<Q",len(payload))+hashlib.sha256(payload).digest()+payload
        parsed, status = comparator.frames(frame,native.decode)
        if not status["complete"] or parsed[0]["value"] != dict(public_manufactured_frame=True):
            raise ValueError("new raw frame parser")
        parsed, status = comparator.frames(frame+bytes([3,0]),native.decode)
        if status["complete"] or len(parsed) != 1 or status["error"] != "partial_frame_header":
            raise ValueError("returned prefix before incomplete next frame")
        save(root / "PREFIX.json", dict(leader=os.getpid(), descendant=observed["pid"],
            pgid=os.getpgrp(), descendant_pgid=observed["pgid"], scope=protocol["scope"],
            numerical_calls=0, work_returned=True))
        own, waited = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
        result = dict(schema="hepta.combined-v2.public-owner-result.v1", study_protocol_sha256=study_protocol_sha256,
            scope=protocol["scope"], complete_diagnostic=True, numerical_calls=0,
            child_waited_cpu=receipt["waited_child_cpu_seconds"],
            science_cpu_lower=own.ru_utime + own.ru_stime + waited.ru_utime + waited.ru_stime,
            new_native_empty_child_gate_and_lifecycle_exercised=True,
            new_native_resource_profile_observed=observed,
            complete_and_incomplete_public_frame_prefix_checked=True,
            original_five_graphs_executed=False)
        save(root / "RESULT.json", result)
        return result
    if protocol["control"] != "timeout_descendant":
        raise ValueError("two fixed public controls")
    child = os.fork()
    if child == 0:
        while True:
            signal.pause()
    save(root / "PREFIX.json", dict(leader=os.getpid(), descendant=child,
        pgid=os.getpgrp(), scope=protocol["scope"], numerical_calls=0,
        descendant_pgid=os.getpgid(child), work_returned=True))
    while True:
        signal.pause()
