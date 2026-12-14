"""Single-attempt WSP34 transport. Root verifies publication before dispatch."""
from pathlib import Path
import datetime
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
import zipfile

ROOT = Path("/home/qian-qi/wsp34_terminal_contract_20261214_5177_v1")
SOURCE = ROOT / "source"
ATTEMPT = ROOT / "attempt_v1"
PRIOR = Path("/home/qian-qi/wsp33_crosslaw_terminal_alias_20261214_5177_v1")
ARCHIVE = Path("/home/qian-qi/wsp30_platform_identity_20261214_5177_v1/run_v1/wsp30_platform_identity_evidence.zip")
ENVIRONMENT = Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1")
PYTHON = ENVIRONMENT / "python_install/python/bin/python3.12"
PROTOCOL_SHA = "39b0d106f1d36457239766304c1844500b9d62ff923377a89d36f81462e07d09"
SEAL_SHA = "de5feda4d35c154387f6457f73ea54d70294b242f0a770da8910be09fdd8dccb"
PYTHON_SHA = "869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
PUBLIC_NAMES = {"RUN_STARTED.json", "RESULTS.json", "MANIFEST.json", "COMPLETE.json", "FAILURE.json"}
PRIVATE_NAMES = {"CERTIFICATES.json", "PARTIAL_CERTIFICATES.json"}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, data):
    with path.open("x") as f:
        json.dump(data, f, indent=2, sort_keys=True, allow_nan=False)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())


def bound(path, expected, size=None):
    if path.is_symlink() or not path.is_file():
        raise ValueError("regular bound input required")
    raw = path.read_bytes()
    if sha(raw) != expected or (size is not None and len(raw) != size):
        raise ValueError("bound input identity differs: " + path.name)
    return raw


def preflight():
    protocol = json.loads(bound(SOURCE / "PROTOCOL_FROZEN.json", PROTOCOL_SHA))
    seal = json.loads(bound(SOURCE / "SOURCE_SEALED.json", SEAL_SHA))
    for name, ident in seal["files"].items():
        bound(SOURCE / name, ident["sha256"], ident["bytes"])
    for name, digest in protocol["source_sha256"].items():
        bound(SOURCE / name, digest)
    bound(ARCHIVE, protocol["snapshot_archive"]["sha256"], protocol["snapshot_archive"]["bytes"])
    for name, ident in protocol["wsp33_inputs"].items():
        bound(PRIOR / name, ident["sha256"], ident["bytes"])
    bound(PYTHON, PYTHON_SHA)
    if 0 not in os.sched_getaffinity(0):
        raise ValueError("fixed CPU 0 unavailable")
    return protocol


def main():
    commit = sys.argv[1]
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("full root-reviewed publication commit required")
    os.umask(0o077)
    ATTEMPT.mkdir(mode=0o700, exist_ok=False)
    started = time.monotonic()
    public, private = ATTEMPT / "run", ATTEMPT / "private"
    receipt = dict(schema="wsp34-single-attempt-transport-v1",
        publication_commit=commit, protocol_sha256=PROTOCOL_SHA,
        launcher_sha256=sha(Path(__file__).read_bytes()),
        utc_started=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        attempt_claimed=True, science_process_started=False, science_attempts=0,
        diagnostic_completed=False, all_terminal_contracts_verified=False,
        timeout=False, return_code=None, fixed_cpu_affinity=[0],
        science_hard_timeout_seconds=60, retry_permitted=False,
        original_inputs_unchanged=False, actual_progress=None,
        numerical_optimization_calls=0, model_forward_calls=0, parameter_edits=0)
    write(ATTEMPT / "ATTEMPT_CLAIM.json", receipt)
    process = None
    try:
        preflight()
        env = dict(os.environ)
        env.pop("PYTHONHOME", None)
        env.update(PYTHONPATH=str(ENVIRONMENT / "deps"), PYTHONNOUSERSITE="1",
            PYTHONDONTWRITEBYTECODE="1", PYTHONHASHSEED="0",
            OMP_NUM_THREADS="1", OPENBLAS_NUM_THREADS="1", MKL_NUM_THREADS="1")
        command = [str(PYTHON), "-B", str(SOURCE / "run_validation.py"),
            "--snapshot-archive", str(ARCHIVE), "--wsp33-root", str(PRIOR),
            "--protocol", str(SOURCE / "PROTOCOL_FROZEN.json"), "--protocol-sha256", PROTOCOL_SHA,
            "--output", str(public), "--private-output", str(private)]
        with (ATTEMPT / "science.stdout.log").open("xb") as out, (ATTEMPT / "science.stderr.log").open("xb") as err:
            process = subprocess.Popen(command, env=env, stdout=out, stderr=err,
                start_new_session=True, preexec_fn=lambda: os.sched_setaffinity(0, {0}))
            receipt.update(science_process_started=True, science_attempts=1)
            try:
                receipt["return_code"] = process.wait(timeout=60)
            except subprocess.TimeoutExpired:
                receipt["timeout"] = True
                raise
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
                receipt["return_code"] = process.returncode
        preflight()
        receipt["original_inputs_unchanged"] = True
        if (public / "RESULTS.json").is_file() and (public / "COMPLETE.json").is_file():
            raw = (public / "RESULTS.json").read_bytes()
            result = json.loads(raw)
            complete = json.loads((public / "COMPLETE.json").read_bytes())
            if complete["results_sha256"] != sha(raw) or result["protocol_sha256"] != PROTOCOL_SHA:
                raise ValueError("completion/result/protocol linkage differs")
            receipt["scientific_status"] = result["status"]
            receipt["actual_progress"] = result["progress"]
            receipt["diagnostic_completed"] = receipt["return_code"] == 0 and not receipt["timeout"]
            receipt["all_terminal_contracts_verified"] = bool(receipt["diagnostic_completed"]
                and result["all_declared_contracts_verified"] and complete["all_declared_contracts_verified"])
        elif (public / "FAILURE.json").is_file():
            receipt["actual_progress"] = json.loads((public / "FAILURE.json").read_bytes())["progress"]
    except BaseException as error:
        receipt.update(transport_error_type=type(error).__name__, transport_error=str(error))
        receipt["diagnostic_completed"] = False
        receipt["all_terminal_contracts_verified"] = False
    finally:
        receipt["elapsed_wall_seconds"] = time.monotonic() - started
        receipt["utc_completed"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        receipt["raw_attempt_directory_retained"] = True
        write(ATTEMPT / "TRANSPORT_RECEIPT.json", receipt)
        entries = []
        for directory, allowed, prefix in ((public, PUBLIC_NAMES, "run"),
                                            (private, PRIVATE_NAMES, "private")):
            if directory.exists():
                for path in sorted(directory.iterdir()):
                    if path.is_symlink() or not path.is_file() or path.name not in allowed:
                        raise ValueError("unexpected retained output; raw evidence preserved")
                    entries.append((path, prefix + "/" + path.name))
        for name in ("ATTEMPT_CLAIM.json", "TRANSPORT_RECEIPT.json", "science.stdout.log", "science.stderr.log"):
            path = ATTEMPT / name
            if path.is_file():
                entries.append((path, name))
        manifest = {name: dict(bytes=path.stat().st_size, sha256=sha(path.read_bytes()))
                    for path, name in entries}
        write(ATTEMPT / "EVIDENCE_MANIFEST.json",
              dict(schema="wsp34-private-evidence-manifest-v1", files=manifest, private_archive=True))
        archive = ATTEMPT / "wsp34_complete_private_evidence.zip"
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as z:
            for path, name in entries:
                z.write(path, name)
            z.write(ATTEMPT / "EVIDENCE_MANIFEST.json", "EVIDENCE_MANIFEST.json")
        print(json.dumps(dict(receipt=receipt, private_archive=dict(bytes=archive.stat().st_size,
            sha256=sha(archive.read_bytes())), private_values_must_not_be_published=True)))
    return 0 if receipt["diagnostic_completed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
