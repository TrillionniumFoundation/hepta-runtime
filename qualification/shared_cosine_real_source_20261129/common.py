"""Fixed public-source inputs and bounded research subprocesses."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time
import urllib.request

for _name in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[_name] = "1"

HERE = Path(__file__).resolve().parent
PROTOCOL_PATH = HERE / "PROTOCOL.json"
P = json.loads(PROTOCOL_PATH.read_text())
HELPER_PATH = HERE.parent / "shared_cosine_compiler_20261129" / "qualify_compiler.py"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return Path(path).read_bytes()


def save(path, value):
    path = Path(path)
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def private_directory(path):
    Path(path).mkdir(mode=0o700, parents=False, exist_ok=False)


def verified(path, pin):
    value = read(path)
    if len(value) != pin["bytes"] or sha(value) != pin["sha256"]:
        raise ValueError("fixed complete source identity differs: " + Path(path).name)
    return value


def helper():
    if sha(read(HELPER_PATH)) != P["qualification_helper_sha256"]:
        raise ValueError("original independent qualification helper changed")
    spec = importlib.util.spec_from_file_location("frozen_qualification", HELPER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def source_url(name):
    return ("https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/"
            + P["reference_commit"] + "/" + P["reference_directory"] + "/" + name)


def download(url, path, pin):
    with urllib.request.urlopen(url, timeout=30) as response:
        value = response.read(pin["bytes"] + 1)
    if len(value) != pin["bytes"] or sha(value) != pin["sha256"]:
        raise ValueError("download differs from the frozen public source: " + Path(path).name)
    with Path(path).open("xb") as stream:
        stream.write(value)
    return dict(bytes=len(value), sha256=sha(value))


def prepare(output):
    private_directory(output)
    source = output / "reference_source"
    private_directory(source)
    receipts = {}
    for seed in P["seeds"]:
        pin = P["archives"][str(seed)]
        url = pin["url"].replace("https://github.com/", "https://raw.githubusercontent.com/").replace("/blob/", "/")
        receipts[pin["file"]] = download(url, output / pin["file"], pin)
    for name, pin in P["reference_source_pins"].items():
        receipts[name] = download(source_url(name), source / name, pin)
    save(output / "INPUTS.json", {"files": receipts, "held_decoded": False,
                                 "archive_bytes_contain_the_previously_seen_held_member": True})


def load_reference(inputs):
    import numpy as np
    if np.__version__ != P["expected_numpy"]:
        raise ValueError("fixed NumPy version differs")
    source = inputs / "reference_source"
    for name, pin in P["reference_source_pins"].items():
        verified(source / name, pin)
    sys.path.insert(0, str(source))
    import core
    import objective_compiler
    import radius_exact
    return np, core, objective_compiler, radius_exact


def child_limits(stage):
    limits = P["process"]
    def apply():
        resource.setrlimit(resource.RLIMIT_AS, (limits["address_space_bytes"],) * 2)
        resource.setrlimit(resource.RLIMIT_CPU,
                           (limits[stage + "_cpu_soft_seconds"], limits[stage + "_cpu_hard_seconds"]))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    return apply


def execute(command, output, stage):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    with (output / (stage + ".stdout")).open("xb") as out, (output / (stage + ".stderr")).open("xb") as err:
        try:
            process = subprocess.run(command, stdout=out, stderr=err, check=False,
                timeout=P["process"][stage + "_wall_seconds"], preexec_fn=child_limits(stage))
            status = {"returncode": process.returncode, "timeout": False}
        except subprocess.TimeoutExpired:
            status = {"returncode": None, "timeout": True}
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    status.update(wall_seconds=time.monotonic() - start,
        child_cpu_seconds=after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
        completed=not status["timeout"] and status["returncode"] == 0,
        automatic_retry=False)
    save(output / (stage + "_PROCESS.json"), status)
    return status
