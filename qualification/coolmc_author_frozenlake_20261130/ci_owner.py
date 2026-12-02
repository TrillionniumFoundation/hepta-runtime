# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Bounded dependency acquisition and one public-author replay; retain failures."""
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import subprocess
import sys
import time
import traceback
import urllib.parse
import urllib.request
import venv

START = time.monotonic()
CPU_START = resource.getrusage(resource.RUSAGE_CHILDREN)
HERE = Path(__file__).resolve().parent
AUTHOR = Path(sys.argv[1]).resolve()
OUT = Path(sys.argv[2]).resolve()
OUT.mkdir(parents=True, exist_ok=False)
PROTOCOL_RAW = (HERE / "PROTOCOL.json").read_bytes()
PROTOCOL = json.loads(PROTOCOL_RAW)
DEADLINE = START + PROTOCOL["budgets"]["dependency_wall_seconds"]
ENV = dict(os.environ, OPENBLAS_NUM_THREADS="1", OMP_NUM_THREADS="1",
           MKL_NUM_THREADS="1", PYTHONDONTWRITEBYTECODE="1", CUDA_VISIBLE_DEVICES="",
           HIP_VISIBLE_DEVICES="", ROCR_VISIBLE_DEVICES="", PIP_NO_CACHE_DIR="1",
           PIP_DISABLE_PIP_VERSION_CHECK="1", MLFLOW_ENABLE_SYSTEM_METRICS_LOGGING="false")
ENV.pop("MLFLOW_TRACKING_URI", None)
if hasattr(os, "sched_getaffinity"):
    permitted = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {permitted[0]})
RESULT = {"schema": "hepta-coolmc-ci-owner-v1", "status": "STARTED", "steps": [],
          "protocol_sha256": hashlib.sha256(PROTOCOL_RAW).hexdigest(),
          "github_source_sha": os.environ.get("GITHUB_SHA"),
          "github_run_id": os.environ.get("GITHUB_RUN_ID"),
          "github_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
          "private_inputs": 0, "scientific_launch_attempted": False,
          "source_scope": "public author artifact only",
          "resolver_network_byte_count": None,
          "resolver_network_bytes_note": PROTOCOL["network_accounting"]}
def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def put(name, raw):
    with (OUT / name).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
def checkpoint():
    raw = canonical(RESULT)
    temp = OUT / "OWNER.current.tmp"
    with temp.open("wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, OUT / "OWNER_CURRENT.json")
def step(label, arguments, timeout, env=ENV):
    begun = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    record = {"label": label, "status": "STARTED"}
    RESULT["steps"].append(record)
    checkpoint()
    try:
        child = subprocess.run(arguments, env=env, capture_output=True, timeout=timeout,
                               cwd=OUT, check=False)
        stdout, stderr = child.stdout, child.stderr
        record.update(status="COMPLETE", returncode=child.returncode)
    except subprocess.TimeoutExpired as error:
        stdout, stderr = error.stdout or b"", error.stderr or b""
        record.update(status="TIMEOUT", returncode=None)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    record.update(wall_seconds=time.monotonic() - begun,
                  child_cpu_seconds=after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
                  stdout_sha256=sha(stdout), stderr_sha256=sha(stderr))
    put(label + ".stdout.log", stdout)
    put(label + ".stderr.log", stderr)
    checkpoint()
    if record["returncode"] != 0:
        raise RuntimeError("bounded phase failed: " + label)
    return stdout
def remaining(maximum):
    value = min(float(maximum), DEADLINE - time.monotonic())
    if value <= 0:
        raise TimeoutError("fixed dependency phase deadline")
    return value
def check_url(url):
    value = urllib.parse.urlsplit(url)
    if (value.scheme != "https" or value.username is not None or value.password is not None
            or value.port not in (None, 443)
            or value.hostname not in {"files.pythonhosted.org", "download.pytorch.org", "download-r2.pytorch.org"}):
        raise ValueError("unapproved public wheel host")
def hash_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()

try:
    if platform.python_version() != PROTOCOL["dependencies"]["python"]:
        raise ValueError("workflow must supply exact frozen Python")
    put("PROTOCOL.json", PROTOCOL_RAW)
    for name, pin in PROTOCOL["qualification_source_pins"].items():
        raw = (HERE / name).read_bytes()
        if pin != {"bytes": len(raw), "sha256": sha(raw)}:
            raise ValueError("externally frozen qualification source: " + name)
    self_pins = {}
    for path in sorted(HERE.iterdir()):
        if path.is_file():
            raw = path.read_bytes()
            self_pins[path.name] = {"bytes": len(raw), "sha256": sha(raw)}
    put("REPLAY_SOURCE_PINS.json", canonical(self_pins))
    environment = OUT.parent / "coolmc-isolated-venv"
    if environment.exists():
        raise FileExistsError("new isolated venv required")
    venv.EnvBuilder(with_pip=True).create(environment)
    python = environment / "bin" / "python"
    requirements = [name + "==" + version for name, version in PROTOCOL["dependencies"].items() if name not in {"python", "jinja2"}]
    jinja = PROTOCOL["explicit_jinja2_wheel"]
    requirements.append("Jinja2 @ " + jinja["url"] + "#sha256=" + jinja["sha256"])
    report_path = OUT / "PIP_RESOLUTION.json"
    step("dependency-resolution",
         [str(python), "-I", "-B", "-m", "pip", "install", "--dry-run", "--ignore-installed",
          "--only-binary=:all:", "--index-url", "https://pypi.org/simple",
          "--extra-index-url", "https://download.pytorch.org/whl/cpu",
          "--report", str(report_path), *requirements],
         remaining(PROTOCOL["budgets"]["resolve_wall_seconds"]))
    resolution = json.loads(report_path.read_bytes())
    downloads = resolution["install"]
    if not 1 <= len(downloads) <= 200:
        raise ValueError("bounded complete dependency set")
    versions = {row["metadata"]["name"].lower().replace("_", "-"): row["metadata"]["version"] for row in downloads}
    for name, version in PROTOCOL["dependencies"].items():
        if name != "python" and versions.get(name) != version:
            raise ValueError("no direct version substitution: " + name)
    wheels = OUT.parent / "coolmc-public-wheelhouse"
    wheels.mkdir(exist_ok=False)
    total_declared = 0
    plan = []
    names = set()
    for row in downloads:
        info = row["download_info"]
        url = info["url"]
        check_url(url)
        digest = info.get("archive_info", {}).get("hashes", {}).get("sha256")
        if digest is None:
            old = info.get("archive_info", {}).get("hash", "")
            digest = old[7:] if old.startswith("sha256=") else None
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("complete wheel SHA required")
        name = urllib.parse.unquote(Path(urllib.parse.urlsplit(url).path).name)
        if not name.endswith(".whl") or "/" in name or "\\" in name or name in names:
            raise ValueError("unique bounded wheel basename")
        names.add(name)
        with urllib.request.urlopen(urllib.request.Request(url, method="HEAD"),
                                    timeout=remaining(30)) as response:
            check_url(response.geturl())
            length_text = response.headers.get("Content-Length")
        if length_text is None or not length_text.isascii() or not length_text.isdigit():
            raise ValueError("wheel Content-Length required before download")
        size = int(length_text)
        if not 0 < size <= PROTOCOL["budgets"]["max_single_wheel_bytes"]:
            raise ValueError("single wheel payload cap")
        total_declared += size
        if total_declared > PROTOCOL["budgets"]["complete_wheel_payload_bytes"]:
            raise ValueError("complete wheel payload cap")
        plan.append({"name": name, "url": url, "bytes": size, "sha256": digest,
                     "package": row["metadata"]["name"], "version": row["metadata"]["version"]})
    put("WHEEL_PLAN.json", canonical({"complete_payload_bytes": total_declared, "wheels": plan,
         "metadata_resolution_traffic_not_included": True}))
    downloaded = 0
    for row in plan:
        path = wheels / row["name"]
        received = 0
        with urllib.request.urlopen(row["url"], timeout=remaining(30)) as response, path.open("xb") as stream:
            check_url(response.geturl())
            while True:
                remaining(30)
                block = response.read(1024 * 1024)
                if not block:
                    break
                received += len(block)
                downloaded += len(block)
                if received > row["bytes"] or downloaded > PROTOCOL["budgets"]["complete_wheel_payload_bytes"]:
                    raise ValueError("actual streamed wheel payload cap")
                stream.write(block)
            stream.flush()
            os.fsync(stream.fileno())
        if received != row["bytes"] or hash_file(path) != row["sha256"]:
            raise ValueError("complete wheel length/SHA mismatch")
    RESULT["independently_streamed_wheel_bytes"] = downloaded
    RESULT["wheel_count"] = len(plan)
    RESULT["wheel_payload_hashes_verified"] = True
    checkpoint()
    step("offline-install",
         [str(python), "-I", "-B", "-m", "pip", "install", "--no-index", "--no-deps",
          *[str(wheels / row["name"]) for row in plan]],
         remaining(PROTOCOL["budgets"]["install_wall_seconds"]))
    installed = step("installed-freeze", [str(python), "-I", "-B", "-m", "pip", "freeze", "--all"], remaining(30))
    put("INSTALLED_FREEZE.txt", installed)
    step("pip-check", [str(python), "-I", "-B", "-m", "pip", "check"], remaining(30))
    RESULT["dependency_wall_seconds"] = time.monotonic() - START
    checkpoint()
    scientific = OUT / "science"
    scientific.mkdir(exist_ok=False)
    begun = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    RESULT["scientific_launch_attempted"] = True
    checkpoint()
    try:
        child = subprocess.run([str(python), "-I", "-B", str(HERE / "replay.py"), str(AUTHOR)],
                               env=ENV, cwd=scientific, capture_output=True,
                               timeout=PROTOCOL["budgets"]["scientific_wall_seconds"], check=False)
        stdout, stderr = child.stdout, child.stderr
        code = child.returncode
        RESULT["scientific_process_status"] = "EXITED"
    except subprocess.TimeoutExpired as error:
        stdout, stderr = error.stdout or b"", error.stderr or b""
        code = None
        RESULT["scientific_process_status"] = "TIMED_OUT_NO_RERUN"
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    put("science.stdout.log", stdout)
    put("science.stderr.log", stderr)
    RESULT.update(scientific_returncode=code, scientific_wall_seconds=time.monotonic()-begun,
                  scientific_child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime)
    if (scientific / "RESULT.json").is_file():
        raw = (scientific / "RESULT.json").read_bytes()
        observed = json.loads(raw)
        RESULT["scientific_result"] = {"bytes": len(raw), "sha256": sha(raw), "status": observed["status"]}
        print(json.dumps(observed, sort_keys=True), flush=True)
    if code != 0 or RESULT.get("scientific_result", {}).get("status") != "PASS":
        raise RuntimeError("public author replay failed; retain complete prefix")
    for name, pin in self_pins.items():
        raw = (HERE / name).read_bytes()
        if pin != {"bytes": len(raw), "sha256": sha(raw)}:
            raise ValueError("frozen replay source changed")
    RESULT["status"] = "PASS"
except BaseException as error:
    RESULT.update(status="FAIL", error_type=type(error).__name__, error=str(error),
                  traceback=traceback.format_exc())
finally:
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    RESULT.update(total_wall_seconds=time.monotonic()-START,
                  child_cpu_seconds=after.ru_utime+after.ru_stime-CPU_START.ru_utime-CPU_START.ru_stime,
                  affinity=sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None)
    checkpoint()
    put("OWNER_RESULT.json", canonical(RESULT))
    pins = {}
    for path in sorted(OUT.rglob("*")):
        if path.is_file():
            pins[str(path.relative_to(OUT))] = {"bytes": path.stat().st_size, "sha256": hash_file(path)}
    put("OUTPUT_PINS.json", canonical(pins))
    print(json.dumps(RESULT, sort_keys=True), flush=True)
raise SystemExit(0 if RESULT["status"] == "PASS" else 2)
